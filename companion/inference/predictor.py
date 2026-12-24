
import numpy as np
import pandas as pd
import shap

from companion.inference.model_loader import (
    ModelLoader,
    EXPECTED_CLASSES,
    STATIC_ONNX_PATH,
)
from companion.inference.feature_explanations import (
    get_feature_description,
    get_dynamic_feature_description,
)

class PredictionError(RuntimeError):
    """Raised when prediction input or inference is invalid."""

class WebsitePredictor:
    """
    Website classification system.

    Static:
        ONNX Runtime + Static Joblib Pipeline
        82 features
        4 classes

    Dynamic:
        Joblib Pipeline:
        Imputer -> StandardScaler -> RandomForestClassifier
        40 features
        4 classes

    Meta:
        ONNX Runtime
        8 inputs
        4 classes
    """

    THREAT_CLASSES = (
        "defacement",
        "malware",
        "phishing",
    )

    EXPECTED_STATIC_FEATURES = 82
    EXPECTED_DYNAMIC_FEATURES = 40
    EXPECTED_META_FEATURES = 8

    def __init__(self, loader=None):

        self.loader = loader or ModelLoader().load_all()

        self.static_session = self.loader.static_session
        self.dynamic_model = self.loader.dynamic_model
        self.dynamic_features = list(self.loader.dynamic_features)
        self.meta_session = self.loader.meta_session

        self.classes = [str(x) for x in EXPECTED_CLASSES]

        self._static_package = None
        self._static_pipeline = None
        self._static_estimator = None
        self._static_features = None

        self._static_explainer = None
        self._static_tree_explainers = {}
        self._dynamic_explainer = None

        self._validate_loaded_models()

    # =========================================================
    # MODEL VALIDATION
    # =========================================================

    def _validate_loaded_models(self):

        if self.static_session is None:
            raise PredictionError("Static ONNX model is not loaded.")

        if self.dynamic_model is None:
            raise PredictionError("Dynamic Joblib model is not loaded.")

        if self.meta_session is None:
            raise PredictionError("Meta ONNX model is not loaded.")

        if len(self.classes) != 4:
            raise PredictionError("Expected exactly 4 classes.")

        if len(set(self.classes)) != 4:
            raise PredictionError("Duplicate class names detected.")

        if set(self.classes) != {
            "benign", "defacement", "malware", "phishing"
        }:
            raise PredictionError(
                f"Unexpected class names: {self.classes}"
            )

        # Validate Static ONNX.

        static_inputs = self.static_session.get_inputs()

        if len(static_inputs) != 1:
            raise PredictionError(
                "Static ONNX must have exactly one input."
            )

        if static_inputs[0].shape[1] != self.EXPECTED_STATIC_FEATURES:
            raise PredictionError(
                f"Static ONNX must accept "
                f"{self.EXPECTED_STATIC_FEATURES} features; "
                f"found {static_inputs[0].shape[1]}."
            )

        # Validate Meta ONNX.

        meta_inputs = self.meta_session.get_inputs()

        if len(meta_inputs) != 1:
            raise PredictionError(
                "Meta ONNX must have exactly one input."
            )

        if meta_inputs[0].shape[1] != self.EXPECTED_META_FEATURES:
            raise PredictionError(
                f"Meta ONNX must accept "
                f"{self.EXPECTED_META_FEATURES} features; "
                f"found {meta_inputs[0].shape[1]}."
            )

        # Validate Dynamic feature names.

        if len(self.dynamic_features) != self.EXPECTED_DYNAMIC_FEATURES:
            raise PredictionError(
                f"Dynamic model must have "
                f"{self.EXPECTED_DYNAMIC_FEATURES} features; "
                f"found {len(self.dynamic_features)}."
            )

        if len(set(self.dynamic_features)) != len(self.dynamic_features):
            raise PredictionError(
                "Dynamic feature names contain duplicates."
            )

        # Validate Dynamic Pipeline.

        if not hasattr(self.dynamic_model, "named_steps"):
            raise PredictionError(
                "Dynamic model must be an sklearn Pipeline."
            )

        steps = self.dynamic_model.named_steps

        required_steps = {
            "imputer",
            "scaler",
            "classifier",
        }

        missing_steps = required_steps - set(steps.keys())

        if missing_steps:
            raise PredictionError(
                f"Dynamic Pipeline missing steps: "
                f"{sorted(missing_steps)}."
            )

        estimator = steps["classifier"]

        if not hasattr(estimator, "predict_proba"):
            raise PredictionError(
                "Dynamic classifier must support predict_proba()."
            )

        if not hasattr(estimator, "classes_"):
            raise PredictionError(
                "Dynamic classifier has no fitted classes_."
            )

        dynamic_classes = [
            str(value) for value in estimator.classes_
        ]

        if dynamic_classes != self.classes:
            raise PredictionError(
                f"Dynamic class order mismatch: {dynamic_classes}; "
                f"expected {self.classes}."
            )

        if estimator.n_features_in_ != self.EXPECTED_DYNAMIC_FEATURES:
            raise PredictionError(
                "Dynamic classifier feature count does not match 40."
            )

        # Validate complete Pipeline interface.

        if not hasattr(self.dynamic_model, "predict_proba"):
            raise PredictionError(
                "Dynamic Pipeline does not support predict_proba()."
            )

    # =========================================================
    # INPUT VALIDATION
    # =========================================================

    @staticmethod
    def _validate_features(data, expected_features, model_name):

        if not isinstance(data, dict):
            raise PredictionError(
                f"{model_name} input must be a dictionary."
            )

        missing = [
            name for name in expected_features
            if name not in data
        ]

        extra = [
            name for name in data
            if name not in expected_features
        ]

        if missing:
            raise PredictionError(
                f"{model_name} missing features: {missing}"
            )

        if extra:
            raise PredictionError(
                f"{model_name} contains unexpected features: {extra}"
            )

        values = []

        for name in expected_features:

            value = data[name]

            if isinstance(value, (bool, np.bool_)):
                value = int(value)

            if not isinstance(
                value,
                (int, float, np.integer, np.floating),
            ):
                raise PredictionError(
                    f"{model_name} feature '{name}' must be numeric."
                )

            value = float(value)

            if not np.isfinite(value):
                raise PredictionError(
                    f"{model_name} feature '{name}' must be finite."
                )

            values.append(value)

        return np.asarray(
            values,
            dtype=np.float32,
        ).reshape(1, -1)

    @staticmethod
    def _validate_probabilities(
        probabilities,
        expected_count,
        model_name,
    ):

        probabilities = np.asarray(
            probabilities,
            dtype=np.float64,
        ).reshape(-1)

        if len(probabilities) != expected_count:
            raise PredictionError(
                f"{model_name} returned {len(probabilities)} "
                f"probabilities; expected {expected_count}."
            )

        if not np.all(np.isfinite(probabilities)):
            raise PredictionError(
                f"{model_name} returned non-finite probabilities."
            )

        if np.any(probabilities < 0) or np.any(probabilities > 1):
            raise PredictionError(
                f"{model_name} probabilities are outside [0, 1]."
            )

        if not np.isclose(probabilities.sum(), 1.0, atol=1e-5):
            raise PredictionError(
                f"{model_name} probabilities do not sum to 1."
            )

        return probabilities

    def _format_result(self, label, probabilities):

        return {
            "label": str(label),
            "probabilities": {
                name: float(probabilities[index])
                for index, name in enumerate(self.classes)
            },
        }

    # =========================================================
    # ONNX HELPERS
    # =========================================================

    @staticmethod
    def _get_onnx_names(session):

        inputs = session.get_inputs()
        outputs = session.get_outputs()

        if len(inputs) != 1:
            raise PredictionError(
                "ONNX model must have exactly one input."
            )

        output_names = [item.name for item in outputs]

        if "label" not in output_names:
            raise PredictionError(
                f"ONNX model has no 'label' output: {output_names}"
            )

        if "probabilities" not in output_names:
            raise PredictionError(
                "ONNX model has no 'probabilities' output: "
                f"{output_names}"
            )

        return inputs[0].name, "label", "probabilities"

    def _run_onnx(self, session, X, model_name):

        input_name, label_name, probability_name = (
            self._get_onnx_names(session)
        )

        outputs = session.run(
            [label_name, probability_name],
            {input_name: X.astype(np.float32)},
        )

        labels = outputs[0]
        probabilities = np.asarray(outputs[1])

        if len(labels) != 1:
            raise PredictionError(
                f"{model_name} returned an unexpected label batch size."
            )

        if probabilities.shape != (1, len(self.classes)):
            raise PredictionError(
                f"{model_name} returned unexpected probability shape: "
                f"{probabilities.shape}."
            )

        label = str(labels[0])

        if label not in self.classes:
            raise PredictionError(
                f"{model_name} returned unknown class: {label}"
            )

        probabilities = self._validate_probabilities(
            probabilities[0],
            len(self.classes),
            model_name,
        )

        return label, probabilities

    # =========================================================
    # STATIC JOBLIB PACKAGE
    # =========================================================

    def _load_static_package(self):

        if self._static_package is not None:
            return

        metadata_path = STATIC_ONNX_PATH.with_name(
            "static_model.joblib"
        )

        if not metadata_path.is_file():
            raise PredictionError(
                f"Static Joblib model not found: {metadata_path}"
            )

        try:
            import joblib

            package = joblib.load(metadata_path)

        except Exception as exc:
            raise PredictionError(
                f"Cannot load Static Joblib package: {exc}"
            ) from exc

        if not isinstance(package, dict):
            raise PredictionError(
                "Static Joblib package must be a dictionary."
            )

        required_keys = {
            "model",
            "feature_names",
        }

        missing = required_keys - set(package.keys())

        if missing:
            raise PredictionError(
                f"Static Joblib package missing keys: {missing}"
            )

        pipeline = package["model"]
        features = list(package["feature_names"])

        if not hasattr(pipeline, "steps") or not pipeline.steps:
            raise PredictionError(
                "Static Joblib model is not a valid Pipeline."
            )

        if len(features) != self.EXPECTED_STATIC_FEATURES:
            raise PredictionError(
                f"Static Joblib has {len(features)} features; "
                f"expected {self.EXPECTED_STATIC_FEATURES}."
            )

        if len(set(features)) != len(features):
            raise PredictionError(
                "Static feature names contain duplicates."
            )

        estimator = pipeline.steps[-1][1]

        if not hasattr(estimator, "classes_"):
            raise PredictionError(
                "Static estimator has no fitted classes_."
            )

        estimator_classes = [
            str(value) for value in estimator.classes_
        ]

        if estimator_classes != self.classes:
            raise PredictionError(
                f"Static estimator class order mismatch: "
                f"{estimator_classes}; expected {self.classes}."
            )

        self._static_package = package
        self._static_pipeline = pipeline
        self._static_estimator = estimator
        self._static_features = features

    # =========================================================
    # RISK CALCULATION
    # =========================================================

    @classmethod
    def _select_threat_class(cls, probabilities):

        return max(
            cls.THREAT_CLASSES,
            key=lambda name: probabilities[name],
        )

    @staticmethod
    def _calculate_static_risk(probabilities):

        risk = sum(
            float(probabilities[name])
            for name in (
                "defacement",
                "malware",
                "phishing",
            )
        )

        if not np.isfinite(risk) or not 0 <= risk <= 1:
            raise PredictionError(
                "Static Risk is outside [0, 1]."
            )

        return float(risk)

    # =========================================================
    # SHAP HELPERS
    # =========================================================

    @staticmethod
    def _normalize_shap_values(
        shap_values,
        class_index,
        feature_count,
        class_count,
    ):

        # SHAP versions may return a list or ndarray.
        if isinstance(shap_values, list):

            if len(shap_values) != class_count:
                raise PredictionError(
                    "Unexpected SHAP class output."
                )

            values = np.asarray(
                shap_values[class_index],
                dtype=np.float64,
            )

            if values.ndim == 2:
                values = values[0]

            return values.reshape(-1)

        values = np.asarray(
            shap_values,
            dtype=np.float64,
        )

        if values.ndim == 3:

            if values.shape == (1, feature_count, class_count):
                return values[0, :, class_index]

            if values.shape == (1, class_count, feature_count):
                return values[0, class_index, :]

        if values.ndim == 2 and values.shape == (1, feature_count):
            if class_count == 1:
                return values[0]

        raise PredictionError(
            f"Unsupported SHAP output shape: {values.shape}"
        )

    @staticmethod
    def _normalize_expected_value(
        expected_value,
        class_index,
        class_count,
    ):

        values = np.asarray(
            expected_value,
            dtype=np.float64,
        ).reshape(-1)

        if len(values) == 1:
            return float(values[0])

        if len(values) == class_count:
            return float(values[class_index])

        raise PredictionError(
            f"Unexpected SHAP base value shape: {values.shape}"
        )

    def _explain_tree(
        self,
        estimator,
        X_transformed,
        features,
        class_name,
        model_name,
        description_function,
        score_type,
        explainer_attribute,
        top_k=4,
    ):

        if class_name not in self.THREAT_CLASSES:
            raise PredictionError(
                "SHAP explanation only supports threat classes."
            )

        if not isinstance(top_k, int) or top_k < 1:
            raise PredictionError(
                "top_k must be a positive integer."
            )

        model_classes = [
            str(value) for value in estimator.classes_
        ]

        if model_classes != self.classes:
            raise PredictionError(
                f"{model_name} class order mismatch."
            )

        class_index = model_classes.index(class_name)

        X_transformed = np.asarray(
            X_transformed,
            dtype=np.float64,
        )

        if X_transformed.shape != (1, len(features)):
            raise PredictionError(
                f"{model_name} transformed input shape "
                f"{X_transformed.shape} does not match "
                f"{len(features)} features."
            )

        explainer = getattr(self, explainer_attribute)

        if explainer is None:
            explainer = shap.TreeExplainer(estimator)
            setattr(self, explainer_attribute, explainer)

        shap_values = explainer.shap_values(
            X_transformed,
            check_additivity=False,
        )

        contributions = self._normalize_shap_values(
            shap_values,
            class_index,
            len(features),
            len(self.classes),
        )

        base_value = self._normalize_expected_value(
            explainer.expected_value,
            class_index,
            len(self.classes),
        )

        if len(contributions) != len(features):
            raise PredictionError(
                f"{model_name} SHAP feature count mismatch."
            )

        if not np.all(np.isfinite(contributions)):
            raise PredictionError(
                f"{model_name} SHAP returned non-finite values."
            )

        positive_indices = np.flatnonzero(
            contributions > 0
        )
        total_positive = float(np.sum(contributions[positive_indices]))

        ranked_indices = sorted(
            positive_indices.tolist(),
            key=lambda index: contributions[index],
            reverse=True,
        )[:top_k]

        explanation_features = []

        for index in ranked_indices:

            feature_name = features[index]

            explanation_features.append({
                "name": feature_name,
                "description": description_function(feature_name),
                "shap_value": float(contributions[index]),
                "contribution_percent": float(contributions[index]) / total_positive * 100.0,
                "direction": "increases",
            })

        return {
            "method": "TreeSHAP",
            "class": class_name,
            "score_type": score_type,
            "base_value": base_value,
            "section_title": (
                f"Factors increasing {model_name.lower()} risk"
            ),
            "features": explanation_features,
        }

    # =========================================================
    # STATIC EXPLANATION
    # =========================================================
    def explain_static(self, static_data, class_name, top_k=4):
        self._load_static_package()

        if class_name not in self.classes:
            raise PredictionError(
                f"Unknown Static explanation class: {class_name}"
            )

        estimator = self._static_estimator

        model_classes = [
            str(value) for value in estimator.classes_
        ]

        if model_classes != self.classes:
            raise PredictionError(
                f"Static class order mismatch: {model_classes}"
            )

        if not hasattr(estimator, "estimators_"):
            raise PredictionError(
                "Static estimator does not contain fitted boosting trees."
            )

        X = self._validate_features(
            static_data,
            self._static_features,
            "Static TreeSHAP",
        )

        X_df = pd.DataFrame(
            X,
            columns=self._static_features,
        )

        try:
            # Apply the exact preprocessing used by the
            # GradientBoostingClassifier during training.
            X_transformed = self._static_pipeline[:-1].transform(
                X_df
            )

            X_transformed = np.asarray(
                X_transformed,
                dtype=np.float64,
            )

            if not np.all(np.isfinite(X_transformed)):
                raise PredictionError(
                    "Static transformed features contain NaN or Inf."
                )

            class_index = self.classes.index(class_name)

            learning_rate = float(estimator.learning_rate)

            # Select only the trees belonging to the requested class.
            class_trees = estimator.estimators_[:, class_index]

            cache_key = class_index

            # Create and cache one TreeExplainer per regression tree.
            if cache_key not in self._static_tree_explainers:

                explainers = []

                for tree in class_trees:

                    explainer = shap.TreeExplainer(
                        tree,
                        feature_perturbation="tree_path_dependent",
                        model_output="raw",
                    )

                    explainers.append(explainer)

                self._static_tree_explainers[cache_key] = explainers

            explainers = self._static_tree_explainers[cache_key]

            if len(explainers) != len(class_trees):
                raise PredictionError(
                    "Static SHAP tree count mismatch."
                )

            # Aggregate SHAP values from all trees of this class.
            total_shap_values = np.zeros(
                len(self._static_features),
                dtype=np.float64,
            )

            total_tree_expected_value = 0.0

            for explainer in explainers:

                tree_values = explainer.shap_values(
                    X_transformed
                )

                tree_values = np.asarray(
                    tree_values,
                    dtype=np.float64,
                )

                if tree_values.ndim == 2:
                    if tree_values.shape[0] != 1:
                        raise PredictionError(
                            "Unexpected Static tree SHAP output shape."
                        )
                    tree_values = tree_values[0]

                if tree_values.shape != (
                    len(self._static_features),
                ):
                    raise PredictionError(
                        "Static tree SHAP feature count mismatch."
                    )

                expected = np.asarray(
                    explainer.expected_value,
                    dtype=np.float64,
                ).reshape(-1)

                if expected.size != 1:
                    raise PredictionError(
                        "Unexpected Static tree expected value."
                    )

                total_shap_values += tree_values
                total_tree_expected_value += float(expected[0])

            # GradientBoostingClassifier uses:
            # initial raw prediction + learning_rate * tree outputs.
            total_shap_values *= learning_rate

            initial_prediction = np.asarray(
                estimator._raw_predict_init(X_transformed),
                dtype=np.float64,
            )

            base_value = (
                float(initial_prediction[0, class_index])
                + learning_rate * total_tree_expected_value
            )

            # Validate SHAP additivity against the estimator's
            # actual raw decision score.
            decision_scores = np.asarray(
                estimator.decision_function(X_transformed),
                dtype=np.float64,
            )

            actual_score = float(
                decision_scores[0, class_index]
            )

            reconstructed_score = (
                base_value + float(np.sum(total_shap_values))
            )

            if not np.isclose(
                reconstructed_score,
                actual_score,
                atol=1e-5,
                rtol=1e-5,
            ):
                raise PredictionError(
                    "Static SHAP additivity check failed: "
                    f"reconstructed={reconstructed_score}, "
                    f"actual={actual_score}"
                )

            if not np.all(np.isfinite(total_shap_values)):
                raise PredictionError(
                    "Static SHAP contains NaN or Inf."
                )

            # Keep only positive contributions and calculate their shares.
            total_positive = float(np.sum(total_shap_values[total_shap_values > 0]))
            ranked_indices = np.argsort(
                total_shap_values
            )[::-1]

            features = []

            for index in ranked_indices:

                shap_value = float(
                    total_shap_values[index]
                )

                if shap_value <= 0:
                    continue

                feature_name = self._static_features[index]

                features.append({
                    "name": feature_name,
                    "description": get_feature_description(
                        feature_name
                    ),
                    "shap_value": shap_value,
                    "contribution_percent": shap_value / total_positive * 100.0,
                    "direction": "increases",
                })

                if len(features) >= top_k:
                    break

            return {
                "method": "TreeSHAP",
                "class": class_name,
                "score_type": "model_output",
                "base_value": float(base_value),
                "section_title": (
                    f"Factors increasing {class_name.lower()} risk"
                ),
                "features": features,
            }

        except PredictionError:
            raise

        except Exception as exc:
            raise PredictionError(
                f"Static TreeSHAP failed: {exc}"
            ) from exc


    # =========================================================
    # DYNAMIC EXPLANATION
    # =========================================================

    def explain_dynamic(
        self,
        dynamic_data,
        class_name,
        top_k=10,
    ):

        features = self.dynamic_features

        X = self._validate_features(
            dynamic_data,
            features,
            "Dynamic TreeSHAP",
        )

        X_df = pd.DataFrame(
            X,
            columns=features,
        )

        try:

            steps = self.dynamic_model.named_steps

            imputer = steps["imputer"]
            scaler = steps["scaler"]
            estimator = steps["classifier"]

            # Apply the same preprocessing as the trained Pipeline.
            X_transformed = imputer.transform(X_df)
            X_transformed = scaler.transform(X_transformed)

            X_transformed = np.asarray(
                X_transformed,
                dtype=np.float64,
            )

            return self._explain_tree(
                estimator=estimator,
                X_transformed=X_transformed,
                features=features,
                class_name=class_name,
                model_name="Dynamic",
                description_function=get_dynamic_feature_description,
                score_type="model_output",
                explainer_attribute="_dynamic_explainer",
                top_k=top_k,
            )

        except PredictionError:
            raise

        except Exception as exc:
            raise PredictionError(
                f"Dynamic TreeSHAP failed: {exc}"
            ) from exc

    # =========================================================
    # STATIC PREDICTION
    # =========================================================
    def predict_static(self, static_data):
        try:
            self._load_static_package()

            X = self._validate_features(
                static_data,
                self._static_features,
                "Static ML",
            )

            label, probabilities = self._run_onnx(
                self.static_session,
                X,
                "Static ML",
            )

            result = self._format_result(label, probabilities)
            result["static_risk"] = self._calculate_static_risk(
                result["probabilities"]
            )

            if label != "benign":
                selected_class = label
                result["explanation_class"] = selected_class

                try:
                    result["explanation"] = self.explain_static(
                        static_data,
                        selected_class,
                        top_k=4,
                    )
                    result["explanation_error"] = None
                except Exception as exc:
                    result["explanation"] = None
                    result["explanation_error"] = str(exc)
            else:
                result["explanation_class"] = None
                result["explanation"] = None
                result["explanation_error"] = None

            risk = result["static_risk"]

            if risk <= 0.25:
                result["decision"] = "static_only"
            elif risk < 0.95:
                result["decision"] = "continue_dynamic"
            else:
                result["decision"] = "high_risk_block_dynamic"

            return result

        except PredictionError:
            raise
        except Exception as exc:
            raise PredictionError(
                f"Static inference failed: {exc}"
            ) from exc
    # =========================================================
    # DYNAMIC PREDICTION
    # =========================================================
    def predict_dynamic(self, dynamic_data):
        try:
            X = self._validate_features(
                dynamic_data,
                self.dynamic_features,
                "Dynamic ML",
            )

            X_df = pd.DataFrame(
                X,
                columns=self.dynamic_features,
            )

            # Apply the complete trained Pipeline.
            raw_probabilities = self.dynamic_model.predict_proba(X_df)[0]

            estimator = self.dynamic_model.named_steps["classifier"]
            model_classes = [
                str(value) for value in estimator.classes_
            ]

            if model_classes != self.classes:
                raise PredictionError(
                    f"Dynamic class order mismatch: {model_classes}"
                )

            probabilities = self._validate_probabilities(
                raw_probabilities,
                len(self.classes),
                "Dynamic ML",
            )

            label = self.classes[int(np.argmax(probabilities))]
            result = self._format_result(label, probabilities)

            threat_probabilities = {
                name: result["probabilities"][name]
                for name in self.THREAT_CLASSES
            }

            selected_threat = max(
                threat_probabilities,
                key=threat_probabilities.get,
            )

            if label != "benign":
                result["explanation_class"] = selected_threat

                try:
                    result["explanation"] = self.explain_dynamic(
                        dynamic_data,
                        selected_threat,
                        top_k=4,
                    )
                    result["explanation_error"] = None
                except Exception as exc:
                    result["explanation"] = None
                    result["explanation_error"] = str(exc)

            else:
                result["explanation_class"] = None
                result["explanation"] = None
                result["explanation_error"] = None

            return result

        except PredictionError:
            raise
        except Exception as exc:
            raise PredictionError(
                f"Dynamic inference failed: {exc}"
            ) from exc
    # =========================================================
    # META PREDICTION
    # =========================================================
    def predict_meta(self, static_result, dynamic_result):
        if static_result is None or dynamic_result is None:
            raise PredictionError(
                "Meta-Classifier requires both Static and Dynamic results."
            )

        try:
            static_probs = self._validate_probabilities(
                [
                    static_result["probabilities"][name]
                    for name in self.classes
                ],
                4,
                "Static result",
            )

            dynamic_probs = self._validate_probabilities(
                [
                    dynamic_result["probabilities"][name]
                    for name in self.classes
                ],
                4,
                "Dynamic result",
            )

            meta_input = np.concatenate([
                static_probs,
                dynamic_probs,
            ]).astype(np.float32).reshape(1, 8)

            label, probabilities = self._run_onnx(
                self.meta_session,
                meta_input,
                "Meta-Classifier",
            )

            return self._format_result(label, probabilities)

        except PredictionError:
            raise
        except Exception as exc:
            raise PredictionError(
                f"Meta inference failed: {exc}"
            ) from exc

    def predict_all(
        self,
        static_data,
        dynamic_data=None,
    ):
        result = {
            "stage": "starting",
            "decision": "unknown",
            "static": None,
            "dynamic": None,
            "meta": None,
            "errors": {},
        }

        # Stage 1: Static analysis.
        try:
            static_result = self.predict_static(static_data)
            result["static"] = static_result
            result["static_risk"] = static_result["static_risk"]

        except Exception as exc:
            result["stage"] = "static_failed"
            result["decision"] = "unknown"
            result["errors"]["static"] = str(exc)
            return result

        static_decision = static_result["decision"]

        # Stage 2A: Low risk.
        if static_decision == "static_only":
            result["stage"] = "static_complete"
            result["decision"] = "static_only"
            return result

        # Stage 2B: Very high risk.
        if static_decision == "high_risk_block_dynamic":
            result["stage"] = "high_static_risk"
            result["decision"] = "ask_user"
            return result

        # Stage 2C: Medium risk.
        if static_decision != "continue_dynamic":
            result["stage"] = "static_decision_invalid"
            result["decision"] = "unknown"
            result["errors"]["static"] = (
                f"Unexpected Static decision: {static_decision}"
            )
            return result

        # Wait for Dynamic Analysis.
        if dynamic_data is None:
            result["stage"] = "awaiting_dynamic"
            result["decision"] = "pending_dynamic"
            return result

        # Stage 3: Dynamic analysis.
        try:
            dynamic_result = self.predict_dynamic(dynamic_data)
            result["dynamic"] = dynamic_result

        except Exception as exc:
            result["stage"] = "dynamic_failed"
            result["decision"] = "unknown"
            result["errors"]["dynamic"] = str(exc)
            return result

        # Stage 4: Meta classification.
        try:
            meta_result = self.predict_meta(
                static_result,
                dynamic_result,
            )
            result["meta"] = meta_result

        except Exception as exc:
            result["stage"] = "meta_failed"
            result["decision"] = "unknown"
            result["errors"]["meta"] = str(exc)
            return result

        # Stage 5: Final decision.
        result["stage"] = "analysis_complete"
        result["decision"] = (
            "dangerous"
            if meta_result["label"] in self.THREAT_CLASSES
            else "benign"
        )

        return result
