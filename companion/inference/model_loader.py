
from pathlib import Path

import joblib
import onnxruntime as ort


# Project root:
# website-protection-system/
PROJECT_ROOT = Path(__file__).resolve().parents[2]

MODEL_DIR = PROJECT_ROOT / "models"

STATIC_ONNX_PATH = MODEL_DIR / "static_model.onnx"
DYNAMIC_JOBLIB_PATH = MODEL_DIR / "dynamic_model.joblib"
META_ONNX_PATH = MODEL_DIR / "decision_tree_meta_model.onnx"

EXPECTED_CLASSES = [
    "benign",
    "defacement",
    "malware",
    "phishing",
]

EXPECTED_STATIC_FEATURES = 82
EXPECTED_DYNAMIC_FEATURES = 40
EXPECTED_META_FEATURES = 8


class ModelLoadError(RuntimeError):
    """Raised when a model cannot be loaded or validated."""


class ModelLoader:
    """
    Loads and validates Static ML, Dynamic ML and Meta-Classifier.

    Static ML: ONNX Runtime
    Dynamic ML: Joblib
    Meta-Classifier: ONNX Runtime
    """

    def __init__(self):
        self.static_session = None
        self.dynamic_package = None
        self.dynamic_model = None
        self.dynamic_features = None
        self.meta_session = None

    @staticmethod
    def _check_file(path: Path):
        if not path.is_file():
            raise ModelLoadError(
                f"Model file does not exist: {path}"
            )

    @staticmethod
    def _validate_onnx_input(
        session,
        expected_name,
        expected_features,
        model_name,
    ):
        inputs = session.get_inputs()

        if len(inputs) != 1:
            raise ModelLoadError(
                f"{model_name} must have exactly one input."
            )

        input_info = inputs[0]

        if input_info.name != expected_name:
            raise ModelLoadError(
                f"Unexpected {model_name} input name: "
                f"{input_info.name}"
            )

        shape = input_info.shape

        if len(shape) != 2:
            raise ModelLoadError(
                f"{model_name} input must be 2-dimensional. "
                f"Actual shape: {shape}"
            )

        feature_dim = shape[1]

        if not isinstance(feature_dim, int):
            raise ModelLoadError(
                f"{model_name} feature dimension is dynamic: {shape}"
            )

        if feature_dim != expected_features:
            raise ModelLoadError(
                f"{model_name} must accept "
                f"{expected_features} features. "
                f"Actual shape: {shape}"
            )

        return input_info

    def load_static_model(self):
        self._check_file(STATIC_ONNX_PATH)

        try:
            session = ort.InferenceSession(
                str(STATIC_ONNX_PATH),
                providers=["CPUExecutionProvider"],
            )

            self._validate_onnx_input(
                session,
                expected_name="input",
                expected_features=EXPECTED_STATIC_FEATURES,
                model_name="Static ONNX",
            )

            self.static_session = session
            return session

        except ModelLoadError:
            raise
        except Exception as exc:
            raise ModelLoadError(
                f"Failed to load Static ONNX: {exc}"
            ) from exc

    def load_dynamic_model(self):
        self._check_file(DYNAMIC_JOBLIB_PATH)

        try:

            package = joblib.load(DYNAMIC_JOBLIB_PATH)

            if not isinstance(package, dict):
                raise ModelLoadError(
                    "Dynamic package must be a dictionary."
                )

            # Actual keys in your current Joblib artifact
            required_keys = {
                "model",
                "feature_names",
                "classes",
                "n_features",
                "model_type",
            }

            missing_keys = required_keys - set(package.keys())

            if missing_keys:
                raise ModelLoadError(
                    f"Dynamic package missing keys: {missing_keys}"
                )

            features = package["feature_names"]
            classes = list(package["classes"])
            model = package["model"]

            # Validate feature names
            if len(features) != EXPECTED_DYNAMIC_FEATURES:
                raise ModelLoadError(
                    f"Expected {EXPECTED_DYNAMIC_FEATURES} features, "
                    f"found {len(features)}."
                )

            if len(features) != len(set(features)):
                raise ModelLoadError(
                    "Duplicate Dynamic feature names detected."
                )

            # Validate stored feature count
            if package["n_features"] != EXPECTED_DYNAMIC_FEATURES:
                raise ModelLoadError(
                    f"Stored n_features mismatch: {package['n_features']}"
                )

            # Validate class order
            if classes != EXPECTED_CLASSES:
                raise ModelLoadError(
                    f"Unexpected Dynamic class order: {classes}"
                )

            # Validate sklearn Pipeline
            if not hasattr(model, "n_features_in_"):
                raise ModelLoadError(
                    "Dynamic model does not expose n_features_in_."
                )

            if model.n_features_in_ != EXPECTED_DYNAMIC_FEATURES:
                raise ModelLoadError(
                    f"Dynamic Pipeline expects {model.n_features_in_} "
                    f"features, expected {EXPECTED_DYNAMIC_FEATURES}."
                )

            # Validate model classes
            model_classes = list(model.classes_)

            if model_classes != EXPECTED_CLASSES:
                raise ModelLoadError(
                    f"Model class order mismatch: {model_classes}"
                )

            if not hasattr(model, "predict_proba"):
                raise ModelLoadError(
                    "Dynamic model does not support predict_proba()."
                )

            # Validate Pipeline preprocessing
            if hasattr(model, "named_steps"):
                imputer = model.named_steps.get("imputer")

                if imputer is not None:
                    if imputer.n_features_in_ != EXPECTED_DYNAMIC_FEATURES:
                        raise ModelLoadError(
                            "Dynamic Imputer feature count mismatch."
                        )

            # Save loaded model
            self.dynamic_package = package
            self.dynamic_model = model
            self.dynamic_features = list(features)

            return model

        except ModelLoadError:
            raise
        except Exception as exc:
            raise ModelLoadError(
                f"Failed to load Dynamic Joblib: {exc}"
            ) from exc


    def load_meta_model(self):
        self._check_file(META_ONNX_PATH)

        try:
            session = ort.InferenceSession(
                str(META_ONNX_PATH),
                providers=["CPUExecutionProvider"],
            )

            self._validate_onnx_input(
                session,
                expected_name="input",
                expected_features=EXPECTED_META_FEATURES,
                model_name="Meta-Classifier ONNX",
            )

            self.meta_session = session

            print(
                f"Meta model loaded successfully: "
                f"{EXPECTED_META_FEATURES} features"
            )

            return session

        except ModelLoadError:
            raise

        except Exception as exc:
            raise ModelLoadError(
                f"Failed to load Meta-Classifier ONNX: {exc}"
            ) from exc

    def load_all(self):
        """
        Load all three models.

        If any model fails, an exception is raised.
        No missing model is replaced with dummy predictions.
        """

        self.load_static_model()
        self.load_dynamic_model()
        self.load_meta_model()

        return self

    def get_status(self):
        return {
            "static_loaded": self.static_session is not None,
            "dynamic_loaded": self.dynamic_model is not None,
            "meta_loaded": self.meta_session is not None,
        }
