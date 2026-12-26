# confium-threshold

> **Internal crate.** Implementation detail of the [`confium`](https://crates.io/crates/confium) package.
> Depend on `confium` instead and use `confium::threshold` (feature `threshold`); this crate's API is not a stable surface.

Product facade for **Confium Threshold** — T-of-N distributed signing.

```toml
confium-threshold = { version = "0.3", features = ["cmp20", "frost-p256"] }
```

See <https://www.confium.org/threshold/>.
