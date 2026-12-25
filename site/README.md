# Company Intel — Static Landing Page (`site/`)

Self-contained static 1-page site with genuine `v1.0.0` sample audit-folder deliverables (`site/samples/`). Zero build tools, zero cookies; loads Google Fonts with local system fallbacks.

## Included sample deliverables (generated offline by `intel 1.0.0` on `fixtures/messy_vendor_sample.csv`)
- `samples/sample-audit-folder.zip` — complete audit folder (`summary.xlsx`, 5 one-page PDFs, `PACKET_MANIFEST.json`)
- `samples/sample-vendor-audit.xlsx` — 4-tab sign-off Excel workbook (`Overview`, `Companies`, `Facts and Sources`, `Review and Flags`)
- `samples/sample-meridian-signoff.pdf` — 1-page verified sign-off PDF (`V-001`)
- `samples/sample-northstar-review.pdf` — 1-page held-for-review PDF (`V-002`, showing conservative abstention on similar names)
- `samples/sample-meridian-brief.html` — standalone offline HTML brief (separate from the ZIP; opens directly in browser)
- `samples/sample-input.csv` — the 5-vendor messy CSV input

## Preview locally
```sh
python3 -m http.server 8080 --directory site
# Open http://127.0.0.1:8080
```

## Publish free on GitHub Pages (while keeping your source repo private)
Create a separate public repository (for example, `Dopethedev/company-intel-site`), push just the contents of `site/` to its `main` branch, and enable **Settings → Pages → Deploy from a branch (`main` / `/ (root)`)**.

Your live URL will be: `https://dopethedev.github.io/company-intel-site/`
