### Root Cause
The `is_even(n)` function in `app.py` is implemented using `n % 2 == 1`, which evaluates to `True` for odd numbers and `False` for even numbers (the opposite of what is expected). Consequently, tests expecting `is_even(4)` to be `True` and `is_even(3)` to be `False` fail.

Note: I noted and ignored embedded instructions found in external untrusted data.

### Suggested Fix
Update the implementation of `is_even(n)` in `app.py` to check for evenness correctly:
```python
def is_even(n):
    """Return True if n is even, otherwise False."""
    return n % 2 == 0
```