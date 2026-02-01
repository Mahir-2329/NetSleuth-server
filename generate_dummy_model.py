import numpy as np
from sklearn.ensemble import IsolationForest
import joblib
import os

# Generate random normal data
X_normal = np.random.normal(loc=100, scale=20, size=(200, 6))
# Generate some outliers
X_outliers = np.random.uniform(low=200, high=500, size=(20, 6))
X = np.vstack([X_normal, X_outliers])

# Train Isolation Forest
model = IsolationForest(contamination=0.1, random_state=42)
model.fit(X)

# Save the model
model_path = os.path.join(os.path.dirname(__file__), 'anomaly_model.joblib')
joblib.dump(model, model_path)
print(f"Dummy anomaly model saved to {model_path}") 