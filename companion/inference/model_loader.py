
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

EXPECTED_STATIC_FEATURES = 84
EXPECTED_DYNAMIC_FEATURES = 42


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

    def load_static_model(self):
        self._check_file(STATIC_ONNX_PATH)

        try:
            session = ort.InferenceSession(
                str(STATIC_ONNX_PATH),
                providers=["CPUExecutionProvider"],
            )

            inputs = session.get_inputs()

            if len(inputs) != 1:
                raise ModelLoadError(
                    "Static ONNX must have exactly one input."
                )

            input_info = inputs[0]

            if input_info.name != "input":
                raise ModelLoadError(
                    f"Unexpected Static input name: {input_info.name}"
                )

            if input_info.shape[1] != EXPECTED_STATIC_FEATURES:
                raise ModelLoadError(
                    "Static model must accept 84 features. "
                    f"Actual shape: {input_info.shape}"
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

            required_keys = {
                "model",
                "feature_names",
                "class_order",
                "model_type",
                "model_version",
            }

            missing_keys = required_keys - set(package.keys())

            if missing_keys:
                raise ModelLoadError(
                    f"Dynamic package missing keys: {missing_keys}"
                )

            features = package["feature_names"]
            classes = package["class_order"]
            model = package["model"]

            if len(features) != EXPECTED_DYNAMIC_FEATURES:
                raise ModelLoadError(
                    f"Dynamic model requires 42 features, "
                    f"found {len(features)}."
                )

            if len(features) != len(set(features)):
                raise ModelLoadError(
                    "Dynamic feature names contain duplicates."
                )

            if classes != EXPECTED_CLASSES:
                raise ModelLoadError(
                    f"Unexpected Dynamic class order: {classes}"
                )

            if model.n_features_in_ != EXPECTED_DYNAMIC_FEATURES:
                raise ModelLoadError(
                    "Dynamic Pipeline feature count mismatch."
                )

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

            inputs = session.get_inputs()

            if len(inputs) != 1:
                raise ModelLoadError(
                    "Meta-Classifier must have exactly one input."
                )

            input_info = inputs[0]

            if input_info.name != "X":
                raise ModelLoadError(
                    f"Unexpected Meta input name: {input_info.name}"
                )

            if input_info.shape[1] != 8:
                raise ModelLoadError(
                    "Meta-Classifier must accept 8 probabilities. "
                    f"Actual shape: {input_info.shape}"
                )

            self.meta_session = session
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