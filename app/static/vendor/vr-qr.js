/*!
 * vr-qr.js — minimal, dependency-free QR Code renderer (byte mode).
 *
 * Scope is deliberately small: versions 1-6 (21x21 ... 41x41), all four EC
 * levels, ISO/IEC 18004 byte-mode segments. That covers short URLs such as a
 * door-pass verification link (up to ~130 bytes at EC level L) with no need
 * for version information blocks, Kanji mode, or structured append.
 *
 * Exposes:
 *   VRQR.matrix(text, opts)  -> { version, ec, mask, size, data: Uint8Array }
 *   VRQR.svg(text, opts)     -> string  (inline SVG markup)
 *   VRQR.attach(el, text, opts)
 *
 * opts: { ec: "L"|"M"|"Q"|"H", quiet: 4, dark: "#0b0b0d", light: "#ffffff",
 *         label: "QR code", margin: 0 }
 *
 * Throws Error("qr_payload_too_long") when the text does not fit version 6.
 * Encoding rules follow ISO/IEC 18004; mask selection uses the four penalty
 * rules defined there.
 */
(function (global) {
  "use strict";

  /* ------------------------------------------------------------------ *
   * Per-version block layout
   * [ecCodewordsPerBlock, group1Blocks, group1DataCodewords,
   *  group2Blocks, group2DataCodewords]
   * Total codewords per version: 26, 44, 70, 100, 134, 172.
   * ------------------------------------------------------------------ */
  var BLOCKS = {
    L: [
      [7, 1, 19, 0, 0],
      [10, 1, 34, 0, 0],
      [15, 1, 55, 0, 0],
      [20, 1, 80, 0, 0],
      [26, 1, 108, 0, 0],
      [18, 2, 68, 0, 0]
    ],
    M: [
      [10, 1, 16, 0, 0],
      [16, 1, 28, 0, 0],
      [26, 1, 44, 0, 0],
      [18, 2, 32, 0, 0],
      [24, 2, 43, 0, 0],
      [16, 4, 27, 0, 0]
    ],
    Q: [
      [13, 1, 13, 0, 0],
      [22, 1, 22, 0, 0],
      [18, 2, 17, 0, 0],
      [26, 2, 24, 0, 0],
      [18, 2, 15, 2, 16],
      [24, 4, 19, 0, 0]
    ],
    H: [
      [17, 1, 9, 0, 0],
      [28, 1, 16, 0, 0],
      [22, 2, 13, 0, 0],
      [16, 4, 9, 0, 0],
      [22, 2, 11, 2, 12],
      [28, 4, 15, 0, 0]
    ]
  };

  // Alignment pattern centre coordinates, indexed by version - 1.
  var ALIGN = [
    [],
    [6, 18],
    [6, 22],
    [6, 26],
    [6, 30],
    [6, 34]
  ];

  // Format-information EC indicator: L=1, M=0, Q=3, H=2 (ISO/IEC 18004 8.9).
  var EC_BITS = { L: 1, M: 0, Q: 3, H: 2 };
  var MAX_VERSION = 6;

  /* ------------------------------------------------------------------ *
   * GF(256) arithmetic, primitive polynomial x^8 + x^4 + x^3 + x^2 + 1
   * ------------------------------------------------------------------ */
  var EXP = new Uint8Array(512);
  var LOG = new Uint8Array(256);
  (function initGalois() {
    var x = 1;
    for (var i = 0; i < 255; i++) {
      EXP[i] = x;
      LOG[x] = i;
      x <<= 1;
      if (x & 0x100) x ^= 0x11d;
    }
    for (var j = 255; j < 512; j++) EXP[j] = EXP[j - 255];
  })();

  function gfMul(a, b) {
    if (a === 0 || b === 0) return 0;
    return EXP[LOG[a] + LOG[b]];
  }

  /** Reed-Solomon generator polynomial of the given degree. */
  function rsGenerator(degree) {
    var poly = new Uint8Array(degree);
    poly[degree - 1] = 1;
    var root = 1;
    for (var i = 0; i < degree; i++) {
      for (var j = 0; j < degree; j++) {
        poly[j] = gfMul(poly[j], root);
        if (j + 1 < degree) poly[j] ^= poly[j + 1];
      }
      root = gfMul(root, 0x02);
    }
    return poly;
  }

  /** Remainder of data * x^degree divided by the generator polynomial. */
  function rsRemainder(data, degree) {
    var gen = rsGenerator(degree);
    var out = new Uint8Array(degree);
    for (var i = 0; i < data.length; i++) {
      var factor = data[i] ^ out[0];
      out.copyWithin(0, 1);
      out[degree - 1] = 0;
      for (var j = 0; j < degree; j++) {
        out[j] ^= gfMul(gen[j], factor);
      }
    }
    return out;
  }

  /* ------------------------------------------------------------------ *
   * Bit buffer
   * ------------------------------------------------------------------ */
  function BitBuffer() {
    this.bytes = [];
    this.length = 0;
  }
  BitBuffer.prototype.append = function (value, bits) {
    for (var i = bits - 1; i >= 0; i--) {
      this.appendBit(((value >>> i) & 1) === 1);
    }
  };
  BitBuffer.prototype.appendBit = function (bit) {
    var index = this.length >> 3;
    if (this.bytes.length <= index) this.bytes.push(0);
    if (bit) this.bytes[index] |= 0x80 >>> (this.length & 7);
    this.length++;
  };

  /* ------------------------------------------------------------------ *
   * Encoding
   * ------------------------------------------------------------------ */
  function utf8Bytes(text) {
    if (global.TextEncoder) return Array.from(new global.TextEncoder().encode(text));
    // Fallback for ancient engines: encodeURIComponent round-trip.
    var encoded = unescape(encodeURIComponent(text));
    var out = [];
    for (var i = 0; i < encoded.length; i++) out.push(encoded.charCodeAt(i));
    return out;
  }

  function headerBits(version) {
    // Byte mode: 4-bit mode indicator + character count (8 bits for v1-9).
    return 4 + (version < 10 ? 8 : 16);
  }

  function dataCodewords(version, ec) {
    var spec = BLOCKS[ec][version - 1];
    return spec[1] * spec[2] + spec[3] * spec[4];
  }

  function pickVersion(byteLength, ec) {
    for (var v = 1; v <= MAX_VERSION; v++) {
      var capacityBits = dataCodewords(v, ec) * 8;
      if (headerBits(v) + byteLength * 8 <= capacityBits) return v;
    }
    throw new Error("qr_payload_too_long");
  }

  function buildCodewords(bytes, version, ec) {
    var spec = BLOCKS[ec][version - 1];
    var ecPerBlock = spec[0];
    var totalData = dataCodewords(version, ec);

    var buffer = new BitBuffer();
    buffer.append(0x4, 4);                 // byte mode
    buffer.append(bytes.length, version < 10 ? 8 : 16);
    for (var i = 0; i < bytes.length; i++) buffer.append(bytes[i], 8);

    // Terminator, then pad to a whole codeword.
    var capacityBits = totalData * 8;
    var terminator = Math.min(4, capacityBits - buffer.length);
    buffer.append(0, terminator);
    buffer.append(0, (8 - (buffer.length & 7)) & 7);

    // Pad bytes 0xEC / 0x11 until the data capacity is full.
    var padBytes = [0xec, 0x11];
    for (var p = 0; buffer.length < capacityBits; p++) buffer.append(padBytes[p & 1], 8);

    var data = buffer.bytes;

    // Split into blocks.
    var blocks = [];
    var offset = 0;
    for (var b = 0; b < spec[1]; b++) {
      blocks.push(data.slice(offset, offset + spec[2]));
      offset += spec[2];
    }
    for (var b2 = 0; b2 < spec[3]; b2++) {
      blocks.push(data.slice(offset, offset + spec[4]));
      offset += spec[4];
    }

    var eccBlocks = blocks.map(function (block) {
      return Array.from(rsRemainder(Uint8Array.from(block), ecPerBlock));
    });

    // Interleave data codewords, then EC codewords.
    var result = [];
    var maxData = Math.max.apply(null, blocks.map(function (blk) { return blk.length; }));
    for (var k = 0; k < maxData; k++) {
      for (var bi = 0; bi < blocks.length; bi++) {
        if (k < blocks[bi].length) result.push(blocks[bi][k]);
      }
    }
    for (var e = 0; e < ecPerBlock; e++) {
      for (var ei = 0; ei < eccBlocks.length; ei++) result.push(eccBlocks[ei][e]);
    }
    return result;
  }

  /* ------------------------------------------------------------------ *
   * Matrix construction
   * ------------------------------------------------------------------ */
  function Matrix(version) {
    this.version = version;
    this.size = version * 4 + 17;
    this.modules = new Uint8Array(this.size * this.size);
    this.reserved = new Uint8Array(this.size * this.size);
  }
  Matrix.prototype.set = function (x, y, dark, reserve) {
    this.modules[y * this.size + x] = dark ? 1 : 0;
    if (reserve) this.reserved[y * this.size + x] = 1;
  };
  Matrix.prototype.get = function (x, y) {
    return this.modules[y * this.size + x] === 1;
  };
  Matrix.prototype.isReserved = function (x, y) {
    return this.reserved[y * this.size + x] === 1;
  };

  function drawFinder(m, cx, cy) {
    for (var dy = -4; dy <= 4; dy++) {
      for (var dx = -4; dx <= 4; dx++) {
        var dist = Math.max(Math.abs(dx), Math.abs(dy));
        var x = cx + dx;
        var y = cy + dy;
        if (x < 0 || y < 0 || x >= m.size || y >= m.size) continue;
        m.set(x, y, dist !== 2 && dist !== 4, true);
      }
    }
  }

  function drawAlignment(m, cx, cy) {
    for (var dy = -2; dy <= 2; dy++) {
      for (var dx = -2; dx <= 2; dx++) {
        var dist = Math.max(Math.abs(dx), Math.abs(dy));
        m.set(cx + dx, cy + dy, dist !== 1, true);
      }
    }
  }

  function drawFunctionPatterns(m) {
    var size = m.size;

    // Timing patterns first; the finder patterns overwrite their ends.
    for (var i = 0; i < size; i++) {
      m.set(6, i, i % 2 === 0, true);
      m.set(i, 6, i % 2 === 0, true);
    }

    drawFinder(m, 3, 3);
    drawFinder(m, size - 4, 3);
    drawFinder(m, 3, size - 4);

    var pos = ALIGN[m.version - 1];
    for (var a = 0; a < pos.length; a++) {
      for (var b = 0; b < pos.length; b++) {
        var last = pos.length - 1;
        if ((a === 0 && b === 0) || (a === 0 && b === last) || (a === last && b === 0)) continue;
        drawAlignment(m, pos[b], pos[a]);
      }
    }

    drawFormatBits(m, 0);   // placeholder, rewritten once the mask is chosen
    m.set(8, size - 8, true, true); // always-dark module
  }

  function formatBitsValue(ec, mask) {
    var data = (EC_BITS[ec] << 3) | mask;
    var rem = data;
    for (var i = 0; i < 10; i++) {
      rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
    }
    return ((data << 10) | rem) ^ 0x5412;
  }

  function drawFormatBits(m, mask) {
    var ec = arguments[2] || m.__ec || "M";
    var bits = formatBitsValue(ec, mask);
    var size = m.size;

    function bit(i) { return ((bits >>> i) & 1) === 1; }

    for (var i = 0; i <= 5; i++) m.set(8, i, bit(i), true);
    m.set(8, 7, bit(6), true);
    m.set(8, 8, bit(7), true);
    m.set(7, 8, bit(8), true);
    for (var j = 9; j < 15; j++) m.set(14 - j, 8, bit(j), true);

    for (var k = 0; k < 8; k++) m.set(size - 1 - k, 8, bit(k), true);
    for (var n = 8; n < 15; n++) m.set(8, size - 15 + n, bit(n), true);
    m.set(8, size - 8, true, true);
  }

  function drawCodewords(m, codewords) {
    var size = m.size;
    var i = 0;
    var totalBits = codewords.length * 8;
    for (var right = size - 1; right >= 1; right -= 2) {
      if (right === 6) right = 5;
      for (var vert = 0; vert < size; vert++) {
        for (var j = 0; j < 2; j++) {
          var x = right - j;
          var upward = ((right + 1) & 2) === 0;
          var y = upward ? size - 1 - vert : vert;
          if (m.isReserved(x, y) || i >= totalBits) continue;
          var byte = codewords[i >> 3];
          m.set(x, y, ((byte >>> (7 - (i & 7))) & 1) === 1, false);
          i++;
        }
      }
    }
  }

  function maskBit(mask, x, y) {
    switch (mask) {
      case 0: return (x + y) % 2 === 0;
      case 1: return y % 2 === 0;
      case 2: return x % 3 === 0;
      case 3: return (x + y) % 3 === 0;
      case 4: return (Math.floor(y / 2) + Math.floor(x / 3)) % 2 === 0;
      case 5: return ((x * y) % 2) + ((x * y) % 3) === 0;
      case 6: return (((x * y) % 2) + ((x * y) % 3)) % 2 === 0;
      case 7: return (((x + y) % 2) + ((x * y) % 3)) % 2 === 0;
      default: return false;
    }
  }

  function applyMask(m, mask) {
    for (var y = 0; y < m.size; y++) {
      for (var x = 0; x < m.size; x++) {
        if (!m.isReserved(x, y) && maskBit(mask, x, y)) {
          var idx = y * m.size + x;
          m.modules[idx] ^= 1;
        }
      }
    }
  }

  /* -------------------------- penalty rules -------------------------- */
  function penalty(m) {
    var size = m.size;
    var score = 0;

    // Rule 1: runs of five or more same-coloured modules in a line.
    for (var y = 0; y < size; y++) {
      var runColor = m.get(0, y);
      var runLength = 1;
      for (var x = 1; x < size; x++) {
        if (m.get(x, y) === runColor) {
          runLength++;
          if (runLength === 5) score += 3;
          else if (runLength > 5) score++;
        } else {
          runColor = m.get(x, y);
          runLength = 1;
        }
      }
    }
    for (var x2 = 0; x2 < size; x2++) {
      var color = m.get(x2, 0);
      var length = 1;
      for (var y2 = 1; y2 < size; y2++) {
        if (m.get(x2, y2) === color) {
          length++;
          if (length === 5) score += 3;
          else if (length > 5) score++;
        } else {
          color = m.get(x2, y2);
          length = 1;
        }
      }
    }

    // Rule 2: 2x2 blocks of one colour.
    for (var by = 0; by < size - 1; by++) {
      for (var bx = 0; bx < size - 1; bx++) {
        var c = m.get(bx, by);
        if (c === m.get(bx + 1, by) && c === m.get(bx, by + 1) && c === m.get(bx + 1, by + 1)) {
          score += 3;
        }
      }
    }

    // Rule 3: finder-like 1:1:3:1:1 patterns with a light margin of 4.
    var p1 = [1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0];
    var p2 = [0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1];
    function matches(getter, start, pattern) {
      for (var i = 0; i < pattern.length; i++) {
        if (getter(start + i) !== (pattern[i] === 1)) return false;
      }
      return true;
    }
    for (var ry = 0; ry < size; ry++) {
      for (var rx = 0; rx <= size - 11; rx++) {
        (function (row) {
          var get = function (i) { return m.get(i, row); };
          if (matches(get, rx, p1) || matches(get, rx, p2)) score += 40;
        })(ry);
      }
    }
    for (var cx = 0; cx < size; cx++) {
      for (var cy = 0; cy <= size - 11; cy++) {
        (function (col) {
          var get = function (i) { return m.get(col, i); };
          if (matches(get, cy, p1) || matches(get, cy, p2)) score += 40;
        })(cx);
      }
    }

    // Rule 4: deviation from a 50% dark ratio, in 5% steps.
    var dark = 0;
    for (var i2 = 0; i2 < m.modules.length; i2++) dark += m.modules[i2];
    var percent = (dark * 100) / (size * size);
    score += Math.floor(Math.abs(percent - 50) / 5) * 10;
    return score;
  }

  function cloneMatrix(m) {
    var copy = new Matrix(m.version);
    copy.modules.set(m.modules);
    copy.reserved.set(m.reserved);
    copy.__ec = m.__ec;
    return copy;
  }

  /* ------------------------------------------------------------------ *
   * Public API
   * ------------------------------------------------------------------ */
  function encode(text, opts) {
    opts = opts || {};
    var ec = String(opts.ec || "M").toUpperCase();
    if (!BLOCKS[ec]) throw new Error("qr_bad_ec_level");

    var bytes = utf8Bytes(String(text));
    var version = opts.version ? Number(opts.version) : pickVersion(bytes.length, ec);
    if (!(version >= 1 && version <= MAX_VERSION)) throw new Error("qr_bad_version");
    if (headerBits(version) + bytes.length * 8 > dataCodewords(version, ec) * 8) {
      throw new Error("qr_payload_too_long");
    }
    var codewords = buildCodewords(bytes, version, ec);

    var base = new Matrix(version);
    base.__ec = ec;
    drawFunctionPatterns(base);
    drawCodewords(base, codewords);

    var forcedMask = (opts.mask === undefined || opts.mask === null) ? null : Number(opts.mask);
    var best = null;
    for (var mask = 0; mask < 8; mask++) {
      if (forcedMask !== null && mask !== forcedMask) continue;
      var candidate = cloneMatrix(base);
      applyMask(candidate, mask);
      drawFormatBits(candidate, mask);
      var score = penalty(candidate);
      if (best === null || score < best.score) best = { score: score, matrix: candidate, mask: mask };
    }

    return {
      version: version,
      ec: ec,
      mask: best.mask,
      size: base.size,
      data: best.matrix.modules
    };
  }

  function svg(text, opts) {
    opts = opts || {};
    var qr = encode(text, opts);
    var quiet = opts.quiet === undefined ? 4 : opts.quiet;
    var dark = opts.dark || "#0b0b0d";
    var light = opts.light || "#ffffff";
    var total = qr.size + quiet * 2;
    var label = opts.label || "QR code";

    var path = [];
    for (var y = 0; y < qr.size; y++) {
      for (var x = 0; x < qr.size; x++) {
        if (qr.data[y * qr.size + x]) path.push("M" + (x + quiet) + " " + (y + quiet) + "h1v1h-1z");
      }
    }

    // Explicit width/height: with only a viewBox, mobile WebKit can compute a
    // zero-size box for an SVG injected via innerHTML inside a flex child.
    return '<svg xmlns="http://www.w3.org/2000/svg" width="100%" height="100%" viewBox="0 0 ' + total + " " + total +
      '" shape-rendering="crispEdges" role="img" aria-label="' + escapeAttr(label) + '"' +
      ' data-qr-version="' + qr.version + '" data-qr-ec="' + qr.ec + '">' +
      '<rect width="' + total + '" height="' + total + '" fill="' + escapeAttr(light) + '"/>' +
      '<path d="' + path.join("") + '" fill="' + escapeAttr(dark) + '"/>' +
      "</svg>";
  }

  function escapeAttr(value) {
    return String(value).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/"/g, "&quot;");
  }

  function attach(node, text, opts) {
    if (!node) return null;
    node.innerHTML = svg(text, opts);
    return node.firstChild;
  }

  global.VRQR = { encode: encode, matrix: encode, svg: svg, attach: attach };
})(typeof window !== "undefined" ? window : this);
