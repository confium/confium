"use strict";
const idx = require("./index.node.cjs");
module.exports = {
  default: idx.init,
  init: idx.init,
  CompositeSignature: idx.CompositeSignature,
  CompositeVerificationResult: idx.CompositeVerificationResult,
};
