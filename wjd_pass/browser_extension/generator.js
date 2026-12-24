(function (root) {
  "use strict";

  const MIN_LENGTH = 12;
  const MAX_LENGTH = 64;
  const LOWERCASE = "abcdefghijklmnopqrstuvwxyz";
  const UPPERCASE = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  const DIGITS = "0123456789";
  const SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?/";
  const AMBIGUOUS_CHARS = "Il1O0o|`'\"{}[]()/\\";
  const AMBIGUOUS = new Set(AMBIGUOUS_CHARS);

  function randomInt(max) {
    if (!Number.isInteger(max) || max <= 0 || max > 0x100000000) {
      throw new RangeError("Invalid random range.");
    }
    const cryptoObj =
      root.crypto || (typeof crypto !== "undefined" ? crypto : null);
    if (!cryptoObj || typeof cryptoObj.getRandomValues !== "function") {
      throw new Error("Secure random number generator is unavailable.");
    }
    const limit = Math.floor(0x100000000 / max) * max;
    const buffer = new Uint32Array(1);
    let value = 0;
    do {
      cryptoObj.getRandomValues(buffer);
      value = buffer[0];
    } while (value >= limit);
    return value % max;
  }

  function normalizeLength(value) {
    const length = Number(value);
    if (!Number.isInteger(length) || length < MIN_LENGTH || length > MAX_LENGTH) {
      throw new RangeError(
        `Password length must be an integer between ${MIN_LENGTH} and ${MAX_LENGTH}.`
      );
    }
    return length;
  }

  function enabledPools(options, avoidAmbiguous) {
    const opts = options && typeof options === "object" ? options : {};
    const pools = [];
    if (opts.useLower !== false) {
      pools.push(LOWERCASE);
    }
    if (opts.useUpper !== false) {
      pools.push(UPPERCASE);
    }
    if (opts.useDigits !== false) {
      pools.push(DIGITS);
    }
    if (opts.useSymbols !== false) {
      pools.push(SYMBOLS);
    }
    return pools
      .map((pool) => {
        if (!avoidAmbiguous) {
          return pool;
        }
        return Array.from(pool)
          .filter((character) => !AMBIGUOUS.has(character))
          .join("");
      })
      .filter((pool) => pool.length > 0);
  }

  function poolSize(options) {
    const opts = options && typeof options === "object" ? options : {};
    return enabledPools(opts, Boolean(opts.avoidAmbiguous)).reduce(
      (total, pool) => total + pool.length,
      0
    );
  }

  function generatePassword(options) {
    const opts = options && typeof options === "object" ? options : {};
    const length = normalizeLength(opts.length === undefined ? 24 : opts.length);
    const pools = enabledPools(opts, Boolean(opts.avoidAmbiguous));
    if (!pools.length) {
      throw new Error("Select at least one character type.");
    }
    if (length < pools.length) {
      throw new Error("Password length is too short for the enabled character types.");
    }
    const alphabet = pools.join("");
    const characters = pools.map((pool) => pool[randomInt(pool.length)]);
    while (characters.length < length) {
      characters.push(alphabet[randomInt(alphabet.length)]);
    }
    for (let index = characters.length - 1; index > 0; index -= 1) {
      const swapIndex = randomInt(index + 1);
      const temporary = characters[index];
      characters[index] = characters[swapIndex];
      characters[swapIndex] = temporary;
    }
    return characters.join("");
  }

  function calculateStrength(options) {
    const opts = options && typeof options === "object" ? options : {};
    let length;
    try {
      length = normalizeLength(opts.length === undefined ? 24 : opts.length);
    } catch (error) {
      return {
        score: 0,
        label: "Invalid",
        entropyBits: 0,
        poolSize: 0,
        suggestions: ["Use a length between 12 and 64."]
      };
    }
    const pool = poolSize(opts);
    if (!pool) {
      return {
        score: 0,
        label: "Very Weak",
        entropyBits: 0,
        poolSize: 0,
        suggestions: ["Select at least one character type."]
      };
    }
    const entropy = Math.round(length * Math.log2(pool) * 10) / 10;
    let score;
    let label;
    if (entropy < 28) {
      score = 0;
      label = "Very Weak";
    } else if (entropy < 36) {
      score = 1;
      label = "Weak";
    } else if (entropy < 60) {
      score = 2;
      label = "Fair";
    } else if (entropy < 80) {
      score = 3;
      label = "Strong";
    } else {
      score = 4;
      label = "Very Strong";
    }
    const suggestions = [];
    if (length < 16) {
      suggestions.push("Use at least 16 characters.");
    }
    if (opts.useSymbols === false) {
      suggestions.push("Add symbols.");
    }
    if (opts.useDigits === false) {
      suggestions.push("Add numbers.");
    }
    if (score < 3) {
      suggestions.push("Enable more character types or increase length.");
    }
    return {
      score,
      label,
      entropyBits: entropy,
      poolSize: pool,
      suggestions
    };
  }

  root.WJDPasswordGenerator = Object.freeze({
    MIN_LENGTH,
    MAX_LENGTH,
    LOWERCASE,
    UPPERCASE,
    DIGITS,
    SYMBOLS,
    AMBIGUOUS_CHARS,
    generatePassword,
    calculateStrength,
    poolSize
  });
})(typeof globalThis !== "undefined" ? globalThis : window);
