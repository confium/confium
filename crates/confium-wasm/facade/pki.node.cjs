"use strict";
const idx = require("./index.node.cjs");
module.exports = {
  default: idx.init,
  init: idx.init,
  Certificate: idx.Certificate,
  SignedData: idx.SignedData,
  canonicalize_xml: idx.canonicalize_xml,
  canonicalize_exclusive_xml: idx.canonicalize_exclusive_xml,
};
