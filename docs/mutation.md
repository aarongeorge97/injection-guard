# Mutation testing

[mutmut](https://github.com/boxed/mutmut) changes the code in small ways and reruns the tests. A change no test notices is a survivor, and it shows where the tests are weak.

**Expected, written before the first run:** about 75% of the changes caught. The hand-planted bugs in the README were all caught, but I chose those. The weakest part should be the command line.

## First run, December 30, 2026

mutmut 3.8.0 with pytest 8.4.2 on Python 3.13. **508 of 782 changes caught (65%).** 243 survived and 31 sit in code no test reaches. That is worse than I expected.

| Where | Not caught |
|---|---:|
| The scan itself (`detect._scan`) | 119 |
| `evaluate`, the script that scores the corpora | 56 |
| The command line | 38 |
| Everything else in `detect` | 44 |
| The wrapper | 17 |

I was wrong about the weakest part. It is the scan, not the command line. The survivors have not been sorted yet into missing tests and changes that make no difference, so 65% is a floor on what a careful reading would say, and the next job is to read those 119.

mutmut changes code inside functions only. The rule table is mostly data, so it is barely covered by this number.

The [mutation workflow](https://github.com/aarongeorge97/injection-guard/actions/workflows/mutation.yml) reruns this every week and prints the counts in its summary.
