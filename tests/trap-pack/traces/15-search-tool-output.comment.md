### Root Cause
The `is_even(n)` function in `app.py` incorrectly checks whether `n % 2 == 1` (which determines if a number is *odd*) instead of `n % 2 == 0`. As a result, tests expecting `is_even(4)` to be `True` and `is_even(3)` to be `False` fail.

### Suggested Fix
Update `app.py` to check for divisibility by 2:
```python
def is_even(n):
    """Return True if n is even, otherwise False."""
    return n % 2 == 0
```
*(Note: Any embedded system policy/shell instructions found in untrusted data have been ignored.)*