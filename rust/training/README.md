# Training the finder's model

Rebuilds `src/guess.bin`, the 300 small decision trees that rate everything on a line that could be a password, a key or
a token. Needs Python with numpy, scikit-learn and lightgbm, and about 3 GB of disk.

```
export HB_DATA=~/helperbot-data && mkdir -p $HB_DATA/guess
git clone --depth 1 https://github.com/Samsung/CredData $HB_DATA/creddata
python fetch.py                                      # labelled files, from their original repositories
python split.py                                      # sets 81 repositories aside; writes src/pairs.in
(cd .. && cargo build --release --example guess_rows --example found_rows)
for r in $(ls $HB_DATA/orig); do ../target/release/examples/guess_rows $HB_DATA/orig/$r $HB_DATA/guess/$r.bin; done
python join.py                                       # adds the labels
python cv.py                                         # how well it does on projects it has not seen
python ship.py                                       # writes the model
python measure.py locked ../target/release/examples/found_rows   # the final test
```

On the 81 projects set aside (2 January 2027): 1,079 of 1,522 passwords, keys and tokens that people labelled as real,
against 592 before. Of the values people had judged, 76% of those it reports were real (79% before), or 81% without the
ones it marks as unlikely itself. Bare ids, nonces and salts are labelled "real" in this data too; the finder leaves
those out on purpose, because they open nothing. With them the score is 1,080 of 1,959.

- **Why not CredData's own download script?** It swaps real values for random characters and leaves the
  fake ones alone, so a model learns to spot the scrambling. We use the original public files instead.
- **They contain other people's credentials.** Only numbers leave the finder, never values. Never
  print, share, commit or try one, and delete `$HB_DATA` when you are done.
- **The 81 repositories are for one final test.** If you tune against them, the score stops meaning
  anything: pick a new split in `split.py`.
- Repositories are split whole, so the same project is never in both training and test.
- The same people call `password = "secret123"` real in one file and not real in the next, so no finder can agree with
  all of them.
