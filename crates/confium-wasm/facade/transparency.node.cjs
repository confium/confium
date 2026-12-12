"use strict";
const idx = require("./index.node.cjs");
module.exports = {
  default: idx.init,
  init: idx.init,
  MerkleTree: idx.MerkleTree,
  InclusionProof: idx.InclusionProof,
  compute_artifact_hash: idx.compute_artifact_hash,
  compute_leaf_hash: idx.compute_leaf_hash,
  tree_head_from_json: idx.tree_head_from_json,
  verify_inclusion_with_head: idx.verify_inclusion_with_head,
};
