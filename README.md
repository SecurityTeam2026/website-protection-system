# Website Protection System

**Chrome Extension + Python Companion**

A machine-learning-based website protection system designed to detect phishing, malware, and defacement through Static and Dynamic Analysis.

## 1. Core Components

- Static ML (82 features)
- Dynamic ML (40 features)
- Meta-Classifier
- Python Companion
- Chrome Native Messaging
- Chrome Extension (Manifest V3)

## 2. Requirements

- Python 3.13
- Google Chrome
- Git
- pip

## 3. Installation

Clone the repository:

```bash
git clone <REPOSITORY_URL>
cd website-protection-system
```

Create a virtual environment:

```bash
python3.13 -m venv venv313
```

Activate the environment:

```bash
source venv313/bin/activate
```

Upgrade pip:

```bash
python -m pip install --upgrade pip setuptools wheel
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Verify dependencies:

```bash
pip check
```

## 4. Model Files

Required model files:

- `models/static_model.joblib`
- `models/dynamic_model.joblib`
- `models/decision_tree_meta_model.joblib`

Ensure all model files are available before running the tests.

## 5. Testing Workflow

Run tests in the following order.

### 5.1. Environment Testing

```bash
python --version
python -m compileall -q companion
pip check
```

### 5.2. Static Feature Testing

Verify the 82-feature schema:

```bash
python -c "from companion.extraction.static_extractor import EXPECTED_FEATURES; assert len(EXPECTED_FEATURES)==82; print('STATIC SCHEMA: PASS')"
```

### 5.3. Dynamic Feature Testing

Verify the 40-feature schema:

```bash
python -c "from companion.extraction.dynamic_extractor import DYNAMIC_FEATURE_NAMES; assert len(DYNAMIC_FEATURE_NAMES)==40; print('DYNAMIC SCHEMA: PASS')"
```

### 5.4. Python Pipeline Testing

```bash
python test_python_pipeline.py
```

### 5.5. Native Messaging Testing

```bash
python test_native.py
```

### 5.6. End-to-End Testing

```bash
python test_e2e.py
```

### 5.7. Unit Testing

```bash
python -m pytest -v
```

Generate coverage report:

```bash
python -m pytest --cov=companion --cov-report=term-missing
```

## 6. Performance Benchmarking

**Benchmark dataset: 2,000 URLs**

Evaluate the following metrics:

| Metric | Description |
|---|---|
| Static Extraction | Static feature extraction time |
| Static Prediction | Static ML inference time |
| Dynamic Extraction | Dynamic analysis execution time |
| Dynamic Prediction | Dynamic ML inference time |
| Meta Prediction | Meta-Classifier inference time |
| Total Latency | Overall processing time |
| RAM Usage | Memory consumption |
| CPU Usage | CPU utilization |

Find benchmark scripts:

```bash
find . -type f -not -path './venv313/*' | grep -Ei 'benchmark|performance'
```

Expected benchmark report:

`results/performance_2000_urls_detailed.csv`

## 7. Testing Summary

| Testing | Test File / Method |
|---|---|
| Environment | Python, dependencies, syntax |
| Static Features | 82-feature schema |
| Dynamic Features | 40-feature schema |
| Python Pipeline | `test_python_pipeline.py` |
| Native Messaging | `test_native.py` |
| End-to-End | `test_e2e.py` |
| Unit Tests | `pytest` |
| Performance | 2,000 URL benchmark |
| Chrome Extension | Manual browser testing |

## 8. Project Goals

- Detect phishing, malware, and defacement.
- Combine Static and Dynamic Machine Learning.
- Improve classification using a Meta-Classifier.
- Provide browser-level website protection.
- Evaluate detection performance and system reliability.

---

**Platform:** Chrome Extension + Python Companion  
**Analysis:** Static ML + Dynamic ML + Meta-Classifier  
**Communication:** Chrome Native Messaging  
**Testing:** Unit, Integration, End-to-End, Security, and Performance Testing
