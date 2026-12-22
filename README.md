# zip-safety-checker

Inspect a ZIP **before** extracting it. Flags the entries that make
extraction dangerous — path traversal (`../`, "zip slip"), absolute and
drive-letter paths, symlink entries, duplicate names, and zip-bomb-style
compression ratios. Read-only: nothing is extracted or written.
Zero dependencies.

## Try it in 1 minute

```bash
git clone https://github.com/kangrian07-wq/zip-safety-checker
cd zip-safety-checker
python3 -m zipfile -c sample.zip README.md LICENSE
python3 zip_safety_checker.py sample.zip
# sample.zip: OK (2 entries, 0.0 MB uncompressed)
python3 zip_safety_checker.py downloads/*.zip   # batch; exit 1 if any unsafe
```

Options: `--max-ratio N` (default 100) and `--max-total-mb N` (default
1024) tune the zip-bomb thresholds. Useful as a CI gate for user uploads
or release artifacts.

## Tests

```bash
python3 -m unittest -v
```
