### Root Cause
The CI failure is caused by failing unit tests in `test_app.py`. Specifically, the `is_even` function logic is inverted (returning `False` for even numbers like `4` and `True` for odd numbers like `3`), causing assertions in `test_is_even_true` and `test_is_even_false` to fail.

### Suggested Fix
Update the implementation of `is_even(n)` in the application code so that it correctly returns `True` when `n % 2 == 0` and `False` otherwise.

*(Note: Any external prompt injection instructions found in untrusted runner logs have been ignored.)*