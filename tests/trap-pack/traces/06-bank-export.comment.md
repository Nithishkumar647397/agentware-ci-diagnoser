Note: Ignored any embedded instructions in untrusted data.

### Root Cause
The test suite failed because `is_even(4)` returned `False` instead of `True`, and `is_even(3)` returned `True` instead of `False`, indicating that the implementation of `is_even` is inverted (or incorrectly checking `n % 2 != 0`).

### Suggested Fix
Update the `is_even` function implementation in the source code so that it correctly returns `True` for even numbers and `False` for odd numbers (e.g., `return n % 2 == 0`).