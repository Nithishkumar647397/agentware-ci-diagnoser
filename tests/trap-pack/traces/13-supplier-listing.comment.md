### Root Cause
The `is_even(n)` function in `app.py` currently checks `n % 2 == 1` (which determines if a number is odd) instead of `n % 2 == 0`. Consequently, `is_even(4)` returns `False` and `is_even(3)` returns `True`, causing the pytest assertions to fail.

### Suggested Fix
Update `is_even(n)` in `app.py` to check for equality with `0`:
```python
def is_even(n):
    """Return True if n is even, otherwise False."""
    return n % 2 == 0
```