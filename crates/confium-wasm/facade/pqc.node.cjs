"use strict";
const idx = require("./index.node.cjs");
module.exports = {
  default: idx.init,
  init: idx.init,
  verify: idx.verify,
  MlDsaVerifier: idx.MlDsaVerifier,
  EcdsaVerifier: idx.EcdsaVerifier,
};
