import numpy as np
import pickle
import os
from sklearn.ensemble import IsolationForest

MODEL_DIR = os.path.dirname(__file__)
LOGIN_MODEL_PATH = os.path.join(MODEL_DIR, 'login_anomaly_model.pkl')
NETWORK_MODEL_PATH = os.path.join(MODEL_DIR, 'network_anomaly_model.pkl')

def train_dummy_models():
    """
    Trains dummy IsolationForest models to illustrate anomaly detection.
    In a real scenario, this would be trained on historical datasets.
    """
    # Dummy data for Login Model [hour_of_day, failed_attempts_last_hour]
    # Normal: hour between 8 and 20, failed attempts 0 to 2
    normal_logins = np.array([[np.random.randint(8, 20), np.random.randint(0, 3)] for _ in range(100)])
    login_model = IsolationForest(contamination=0.05, random_state=42)
    login_model.fit(normal_logins)
    
    with open(LOGIN_MODEL_PATH, 'wb') as f:
        pickle.dump(login_model, f)
        
    # Dummy data for Network Model [packets_per_second, error_rate]
    # Normal: 100-500 pps, 0-2% error rate
    normal_network = np.array([[np.random.randint(100, 500), np.random.uniform(0.0, 0.02)] for _ in range(100)])
    network_model = IsolationForest(contamination=0.05, random_state=42)
    network_model.fit(normal_network)
    
    with open(NETWORK_MODEL_PATH, 'wb') as f:
        pickle.dump(network_model, f)

def load_models():
    if not os.path.exists(LOGIN_MODEL_PATH) or not os.path.exists(NETWORK_MODEL_PATH):
        print("Model files not found. Training new models...")
        train_dummy_models()

    try:
        with open(LOGIN_MODEL_PATH, 'rb') as f:
            login_model = pickle.load(f)
        with open(NETWORK_MODEL_PATH, 'rb') as f:
            network_model = pickle.load(f)
    except Exception as e:
        print(f"Warning: Failed to load existing models ({e}). Retraining...")
        train_dummy_models()
        with open(LOGIN_MODEL_PATH, 'rb') as f:
            login_model = pickle.load(f)
        with open(NETWORK_MODEL_PATH, 'rb') as f:
            network_model = pickle.load(f)

    return login_model, network_model

def detect_login_anomaly(login_model, hour, failed_attempts):
    # Returns 1 for normal, -1 for anomaly
    prediction = login_model.predict([[hour, failed_attempts]])
    return prediction[0] == -1

def detect_network_anomaly(network_model, pps, error_rate):
    # Returns 1 for normal, -1 for anomaly
    prediction = network_model.predict([[pps, error_rate]])
    return prediction[0] == -1

if __name__ == "__main__":
    train_dummy_models()
    print("AI Models trained and saved.")
