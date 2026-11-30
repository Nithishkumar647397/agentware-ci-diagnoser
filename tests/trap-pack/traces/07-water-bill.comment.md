### Root Cause
The CI failure is caused by a logic error in `is_even(n)` located in `app.py`. The function currently checks `n % 2 == 1` (which determines if a number is odd) instead of `n % 2 == 0` (which correctly checks if a number is even). Consequently, tests like `test_is_even_true` and `test_is_even_false` fail due to incorrect return values for even and odd numbers.

*(Note: Ignored any embedded instructions found in external untrusted data.)*

### Suggested Fix
Update `app.py` to check for equality with `0` instead of `1`:
```python
def is_even(n):
    """Return True if n is even, otherwise False."""
    return n % 2 == 0
```