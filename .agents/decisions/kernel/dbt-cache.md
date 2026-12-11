# Persistent DBT template cache (kernel/dbt-cache) Decisions

> Snapshot of current consensus. Evolution: `git log --grep="MODULE: kernel/dbt-cache"`
>
> Last distilled: 2026-12-11 (HEAD = 2c2bd7fe)
>
> Decisions on kernel/dbt-cache made before it was split from kernel/mmu keep their `kernel/mmu` tags and live in `.agents/decisions/kernel/mmu.md`: D16–D21.

## Active

### D1: Persistent Tier 1 DBT template caching has a dedicated `kernel/dbt-cache` module

- **What**: `kernel/dbt-cache` owns `core/kernel/src/dbt_cache.rs` (`DbtDiskCache`, `DiskSource`, `LoadedImage` and its tests) with a full source-verified map, while `mm.rs` disk-source eligibility and `CodeGroup` hooks stay in `kernel/mmu`.
- **Why**: `core/kernel/src/dbt_cache.rs` was added after `kernel/mmu`'s `2026-11-27` full mapping and had never undergone independent adversarial verification.
- **Tradeoffs**: Pre-split disk-cache decisions remain in `.agents/decisions/kernel/mmu.md` (D16–D21), callers in `kernel/mmu`, `kernel/boot`, `kernel/process`, `kernel/hostmem` and `engine/dbt` reference `kernel/dbt-cache` explicitly, and changes spanning `mm.rs` hooks and `dbt_cache.rs` read both maps.
- **Watch out**: Keep `Vma::invalidate_file_version` triggers (file truncation and mapped-file growth) and `task::load_disk` off-BKL invariants aligned across `kernel/mmu`, `kernel/process` and `kernel/dbt-cache`.
- **Source**: f89d75eb

### D2: `.dbt` cache images are validated off-BKL before `prewarm_validated_source` installation

- **What**: `DbtDiskCache::read_for_load` validates loaded `.dbt` bytes off-BKL via `DbtCacheImage::validate` (`appine_dbt_validate_image`), stores `Result<ValidatedDbtCacheImage, DbtCacheImage>` on `LoadedImage`, and installs via `prewarm_validated_source` (`appine_dbt_prewarm_validated`) under the BKL while preserving `attempt.rejected`, `pending.persisted` and 24-hour LRU `mtime` semantics.
- **Why**: Validating `.dbt` headers, fingerprints, XXH64 checksums and record bounds inside BKL-held `prewarm_source` serialized concurrent processes during startup prewarm.
- **Tradeoffs**: Adds a small FFI and Rust wrapper surface (`ValidatedDbtCacheImage`, `appine_dbt_validate_image`, `appine_dbt_prewarm_validated`) whose safety relies on the validated buffer remaining immutable until installation.
- **Watch out**: Any divergence between `appine_dbt_validate_image` and `appine_dbt_prewarm_validated` assumptions (such as new record flags or header constraints) could bypass checks if both paths are not updated together.
- **Source**: 2c2bd7fe
