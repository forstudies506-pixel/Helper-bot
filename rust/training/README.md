# Training the key detector

Rebuilds `src/verdict_model.in`. Needs Python with numpy and scikit-learn 1.9.1, and about 2 GB of disk.

```
export HB_DATA=~/helperbot-data && mkdir -p $HB_DATA
git clone --depth 1 https://github.com/Samsung/CredData $HB_DATA/creddata
python fetch.py                                      # labelled files, from their original repositories
python split.py                                      # sets 81 repositories aside; writes src/pairs.in
(cd .. && cargo build --release --example training_rows)
python join.py && python wide.py                     # turns candidates into numbers, adds the labels
python cv.py                                         # compares model types; never opens the 81
python ship.py                                       # the final test, then writes the model
```

- **Why not CredData's own download script?** It swaps real values for random characters and leaves the
  fake ones alone, so a model learns to spot the scrambling. We use the original public files instead.
- **They contain other people's credentials.** Only numbers leave the scanner, never values. Never
  print, share, commit or try one, and delete `$HB_DATA` when you are done.
- **The 81 repositories are for one final test.** If you tune against them, the score stops meaning
  anything: pick a new split in `split.py`.
- Repositories are split whole, so the same project is never in both training and test.
