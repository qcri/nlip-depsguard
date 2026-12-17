import numpy as np
from scipy import stats

rng = np.random.default_rng(0)
x = np.linspace(0, 10, 10)
y = 2.5 * x + 1.0 + rng.normal(scale=1.0, size=x.size)

result = stats.linregress(x, y)
print(f"slope: {result.slope:.4f}")
