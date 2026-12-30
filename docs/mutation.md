# Mutation testing

[mutmut](https://github.com/boxed/mutmut) changes the code in small ways and reruns the tests. A change no test notices is a survivor, and it shows where the tests are weak.

**Expected, written before the first run:** about 75% of the changes caught. The hand-planted bugs in the README were all caught, but I chose those. The weakest part should be the command line.
