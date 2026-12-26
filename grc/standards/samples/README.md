# Sample regulatory documents

`payment_operator_regulation.txt` is a short payment regulation that the team wrote to test document
ingestion. It is synthetic and is not a real law. The platform does not know it in advance, so it plays
the part of the "unseen document" in the CNC 419 report, section 5.

Upload it to a running GRC service:

```bash
python scripts/panel_checks.py document                       # in-process, no Docker needed
python scripts/panel_checks.py document --file my_law.txt     # any other text
```

The paraphrased controls of the pre-loaded frameworks are in `grc/standards/catalogue.json`.
