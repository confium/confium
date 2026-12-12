"use strict";
const idx = require("./index.node.cjs");
module.exports = {
  default: idx.init,
  init: idx.init,
  verifySignatif: idx.verifySignatif,
  verifyTrustedArtifact: idx.verifyTrustedArtifact,
};
