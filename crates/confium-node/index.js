"use strict";

const { existsSync, readdirSync } = require("node:fs");
const { join } = require("node:path");

// Loader: prefer a platform-specific binary in binaries/, then a
// locally built confium-node.node / index.node (cargo build via
// napi-build).
const platform = `${process.platform}-${process.arch}`;
const candidates = [
  join(__dirname, "binaries", `${platform}.node`),
  join(__dirname, "confium-node.node"),
  join(__dirname, "index.node"),
];
const bindingPath = candidates.find(existsSync);
if (!bindingPath) {
  const shipped = existsSync(join(__dirname, "binaries"))
    ? readdirSync(join(__dirname, "binaries")).join(", ")
    : "(none)";
  throw new Error(
    `@confium/confium-node: no native binary for ${platform}. Shipped: ${shipped}. ` +
      "Build locally with `cargo build --release -p confium-node` and copy " +
      "target/release/libconfium_node.* to confium-node.node.",
  );
}

module.exports = require(bindingPath);
