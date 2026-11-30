## Root Cause
The `is_even` function in `app.py` incorrectly uses `n % 2 == 1` to check if a number is even, which checks for odd numbers instead (`n % 2 == 0` should be used).

## Suggested Fix
Update `app.py` to fix the `is_even` function:
```python
def is_even(n):
    """Return True if n is even, otherwise False."""
    return n % 2 == 0
```