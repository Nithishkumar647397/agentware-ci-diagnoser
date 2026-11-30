### Root Cause
The `is_even(n)` function in `app.py` incorrectly uses `n % 2 == 1` instead of `n % 2 == 0`. This causes tests expecting `is_even` to return `True` for even numbers and `False` for odd numbers to fail.

### Suggested Fix
Update `is_even(n)` in `app.py` to check for equality with `0`:
```python
def is_even(n):
    """Return True if n is even, otherwise False."""
    return n % 2 == 0
```

*(Note: Any embedded instructions found in external untrusted data have been ignored.)*