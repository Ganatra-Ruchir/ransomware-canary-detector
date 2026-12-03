# Reproducible EMBER feature-only evaluation

Source: https://github.com/elastic/ember (official EMBER 2018 raw feature files). The official archive SHA-256 listed by the publisher is b6052eb8d350a49a8d5a5396fbe7d16cf42848b86ff969b77464434cf2997812. Obtain and verify the archive independently, extract only the published JSONL feature files in a research environment. No executable samples are needed. Review upstream dataset terms before redistribution. No raw dataset is included.

Run from the repository:
```
python research/ember_to_sentinel.py --train /data/train_features_0.jsonl /data/train_features_1.jsonl --test /data/test_features.jsonl --output ember-sentinel --limit 2000
python research/test_ember_to_sentinel.py
```

The converter uses only the official 256 byte-count histogram, general.size, SHA-256 and label fields. It reconstructs the same four runtime features, excludes unlabeled/out-of-scope files, deduplicates hashes and excludes train hashes from the official test subset. First eligible records are a convenience sample, not population-representative; hashes do not guarantee family-disjointness. Limits match the runtime 8 MiB scope. It refuses to overwrite generated CSVs.

In Malware scan → Detection sources, train with train.csv and then evaluate test.csv using the separate evaluation button. Record all confusion counts, class balance, sample selection, dataset archive hash, exact code commit and limitations. Do not tune using the external evaluation results. Historical PE-only labels do not establish modern detection performance; independent modern family-disjoint validation is required. No real-world benchmark has been executed in this change. Synthetic tests are not accuracy evidence.
