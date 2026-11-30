
import numpy as np
import pandas as pd
import joblib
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
    Runs Static ML, Dynamic ML and Meta-Classifier.

    Static: ONNX Runtime
    Static explanation: TreeSHAP
    Dynamic: Joblib
    Meta: ONNX Runtime
    """

    THREAT_CLASSES = (
        "defacement",
        "malware",
        "phishing",
    )

    def __init__(self, loader=None):
        self.loader = loader or ModelLoader().load_all()

        self.static_session = self.loader.static_session
        self.dynamic_model = self.loader.dynamic_model
        self.dynamic_features = self.loader.dynamic_features
        self.meta_session = self.loader.meta_session

        self.classes = list(EXPECTED_CLASSES)

        self._static_package = None
        self._static_pipeline = None
        self._static_estimator = None
        self._static_features = None

        # Lazy cache of explainers, indexed by threat class.
        self._tree_explainers = {}
        # Lazy cache for the Dynamic Random Forest TreeExplainer.
        self._dynamic_tree_explainer = None

    @staticmethod
    def _validate_features(data, expected_features, model_name):
        if not isinstance(data, dict):
            raise PredictionError(
                f"{model_name} input must be a dictionary."
            )

        missing = [
            feature
            for feature in expected_features
            if feature not in data
        ]

        extra = [
            feature
            for feature in data
            if feature not in expected_features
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

        for feature in expected_features:
            value = data[feature]

            if isinstance(value, (bool, np.bool_)):
                value = int(value)

            if not isinstance(
                value,
                (int, float, np.integer, np.floating),
            ):
                raise PredictionError(
                    f"{model_name} feature '{feature}' must be numeric."
                )

            value = float(value)

            if not np.isfinite(value):
                raise PredictionError(
                    f"{model_name} feature '{feature}' must be finite."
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

        if (
            np.any(probabilities < 0)
            or np.any(probabilities > 1)
        ):
            raise PredictionError(
                f"{model_name} returned probabilities outside [0, 1]."
            )

        if not np.isclose(
            probabilities.sum(),
            1.0,
            atol=1e-5,
        ):
            raise PredictionError(
                f"{model_name} probabilities do not sum to 1."
            )

        return probabilities

    @staticmethod
    def _format_result(label, probabilities, classes):
        return {
            "label": str(label),
            "probabilities": {
                name: float(probabilities[index])
                for index, name in enumerate(classes)
            },
        }

    def _load_static_package(self):
        """Load the original Static Joblib package once for TreeSHAP."""
        if self._static_package is not None:
            return

        metadata_path = STATIC_ONNX_PATH.with_name(
            "static_model.joblib"
        )

        if not metadata_path.is_file():
            raise PredictionError(
                f"Static Joblib model not found: {metadata_path}"
            )

        package = joblib.load(metadata_path)

        required_keys = {
            "model",
            "feature_names",
            "class_order",
        }

        missing = required_keys - set(package.keys())

        if missing:
            raise PredictionError(
                f"Static Joblib package missing keys: {missing}"
            )

        pipeline = package["model"]

        if not hasattr(pipeline, "steps") or not pipeline.steps:
            raise PredictionError(
                "Static Joblib model is not a valid Pipeline."
            )

        estimator = pipeline.steps[-1][1]

        if not hasattr(estimator, "estimators_"):
            raise PredictionError(
                "Static estimator does not expose Gradient Boosting trees."
            )

        features = list(package["feature_names"])
        package_classes = list(package["class_order"])
        estimator_classes = [
            str(value)
            for value in estimator.classes_
        ]

        if len(features) != 84:
            raise PredictionError(
                "Static Joblib feature count is not 84."
            )

        if len(set(features)) != len(features):
            raise PredictionError(
                "Static feature names contain duplicates."
            )

        if package_classes != self.classes:
            raise PredictionError(
                "Static Joblib class order does not match expected classes."
            )

        if estimator_classes != self.classes:
            raise PredictionError(
                "Static estimator class order does not match expected classes."
            )

        self._static_package = package
        self._static_pipeline = pipeline
        self._static_estimator = estimator
        self._static_features = features

    def _get_static_feature_names(self):
        self._load_static_package()
        return self._static_features

    @classmethod
    def _select_threat_class(cls, probabilities):
        """Select the highest-probability threat class, excluding benign."""
        return max(
            cls.THREAT_CLASSES,
            key=lambda name: probabilities[name],
        )

    @staticmethod
    def _calculate_static_risk(probabilities):
        """Static Risk = P(defacement) + P(malware) + P(phishing)."""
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
                "Calculated Static Risk is outside [0, 1]."
            )

        return float(risk)

    def _get_tree_explainers(self, class_name):
        """Create and cache TreeExplainer objects for one threat class."""
        if class_name in self._tree_explainers:
            return self._tree_explainers[class_name]

        self._load_static_package()

        if class_name not in self.THREAT_CLASSES:
            raise PredictionError(
                f"Unsupported TreeSHAP class: {class_name}"
            )

        class_index = self.classes.index(class_name)

        trees = self._static_estimator.estimators_[:, class_index]

        explainers = [
            shap.TreeExplainer(tree)
            for tree in trees
        ]

        if len(explainers) != 200:
            raise PredictionError(
                f"Expected 200 trees for {class_name}; "
                f"found {len(explainers)}."
            )

        self._tree_explainers[class_name] = explainers

        return explainers

    def explain_static(self, static_data, class_name, top_k=10):
        """
        Explain one selected threat class.

        SHAP values represent contributions to raw score,
        not direct changes in predicted probability.
        Only positive contributions are returned for display.
        """
        if class_name not in self.THREAT_CLASSES:
            raise PredictionError(
                "TreeSHAP only supports threat classes."
            )

        if not isinstance(top_k, int) or top_k < 1:
            raise PredictionError(
                "top_k must be a positive integer."
            )

        self._load_static_package()

        features = self._get_static_feature_names()

        X = self._validate_features(
            static_data,
            features,
            "Static TreeSHAP",
        )

        X_df = pd.DataFrame(
            X,
            columns=features,
        )

        try:
            # Apply the exact original preprocessing pipeline.
            X_transformed = self._static_pipeline[:-1].transform(
                X_df
            )

            X_transformed = np.asarray(
                X_transformed,
                dtype=np.float64,
            )

            if X_transformed.shape != (1, 84):
                raise PredictionError(
                    "Unexpected transformed Static feature shape."
                )

            class_index = self.classes.index(class_name)
            explainers = self._get_tree_explainers(class_name)

            contributions = np.zeros(
                len(features),
                dtype=np.float64,
            )

            base_value = float(
                self._static_estimator._raw_predict_init(
                    X_transformed
                )[0, class_index]
            )

            learning_rate = float(
                self._static_estimator.learning_rate
            )

            for explainer in explainers:
                shap_values = explainer.shap_values(
                    X_transformed
                )

                shap_values = np.asarray(
                    shap_values,
                    dtype=np.float64,
                ).reshape(-1)

                if len(shap_values) != len(features):
                    raise PredictionError(
                        "TreeSHAP returned an unexpected feature count."
                    )

                expected_value = float(
                    np.asarray(
                        explainer.expected_value,
                        dtype=np.float64,
                    ).reshape(-1)[0]
                )

                contributions += learning_rate * shap_values
                base_value += learning_rate * expected_value

            reconstructed_score = (
                base_value + float(contributions.sum())
            )

            actual_score = float(
                self._static_estimator.decision_function(
                    X_transformed
                )[0, class_index]
            )

            if not np.isclose(
                reconstructed_score,
                actual_score,
                rtol=1e-6,
                atol=1e-6,
            ):
                raise PredictionError(
                    "TreeSHAP reconstruction does not match "
                    "the Static model raw score."
                )

            # Only positive SHAP contributions are displayed.
            positive_indices = np.flatnonzero(
                contributions > 0
            )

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
                    "description": get_feature_description(
                        feature_name
                    ),
                    "shap_value": float(contributions[index]),
                    "direction": "increases",
                })

            return {
                "method": "TreeSHAP",
                "class": class_name,
                "score_type": "raw_score",
                "raw_score": actual_score,
                "base_value": float(base_value),
                "reconstruction_error": float(
                    abs(reconstructed_score - actual_score)
                ),
                "section_title": "Factors increasing risk",
                "features": explanation_features,
            }

        except PredictionError:
            raise
        except Exception as exc:
            raise PredictionError(
                f"TreeSHAP explanation failed: {exc}"
            ) from exc

    def predict_static(self, static_data):
        """Run Static ONNX inference, calculate Static Risk and TreeSHAP."""
        try:
            expected_features = (
                self.static_session.get_inputs()[0].shape[1]
            )

            if expected_features != 84:
                raise PredictionError(
                    f"Unexpected Static feature count: {expected_features}"
                )

            X = self._validate_features(
                static_data,
                self._get_static_feature_names(),
                "Static ML",
            )

            labels, outputs = self.static_session.run(
                ["label", "probabilities"],
                {"input": X},
            )

            probabilities = self._validate_probabilities(
                outputs[0],
                len(self.classes),
                "Static ML",
            )

            label = str(labels[0])

            if label not in self.classes:
                raise PredictionError(
                    f"Static ML returned unknown class: {label}"
                )

            result = self._format_result(
                label,
                probabilities,
                self.classes,
            )

            result["static_risk"] = self._calculate_static_risk(
                result["probabilities"]
            )

            selected_class = self._select_threat_class(
                result["probabilities"]
            )

            result["explanation_class"] = selected_class

            try:
                result["explanation"] = self.explain_static(
                    static_data,
                    selected_class,
                    top_k=10,
                )
                result["explanation_error"] = None

            except PredictionError as exc:
                result["explanation"] = None
                result["explanation_error"] = str(exc)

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

    
    def explain_dynamic(self, dynamic_data, class_name, top_k=10):
        """
        Explain the selected Dynamic threat class using TreeSHAP.

        The Dynamic Random Forest is explained after applying its
        original SimpleImputer. SHAP contributions are measured
        against the selected class probability.
        """
        if class_name not in self.THREAT_CLASSES:
            raise PredictionError(
                "Dynamic TreeSHAP only supports threat classes."
            )

        if not isinstance(top_k, int) or top_k < 1:
            raise PredictionError(
                "top_k must be a positive integer."
            )

        try:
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

            # Retrieve the original fitted Pipeline components.
            if not hasattr(self.dynamic_model, "named_steps"):
                raise PredictionError(
                    "Dynamic model is not the expected sklearn Pipeline."
                )

            if (
                "imputer" not in self.dynamic_model.named_steps
                or "model" not in self.dynamic_model.named_steps
            ):
                raise PredictionError(
                    "Dynamic Pipeline must contain imputer and model steps."
                )

            imputer = self.dynamic_model.named_steps["imputer"]
            estimator = self.dynamic_model.named_steps["model"]

            if not hasattr(estimator, "estimators_"):
                raise PredictionError(
                    "Dynamic estimator does not expose fitted decision trees."
                )

            if len(estimator.estimators_) != 200:
                raise PredictionError(
                    "Expected 200 Dynamic Random Forest trees."
                )

            # Apply the exact fitted preprocessing step.
            X_transformed = np.asarray(
                imputer.transform(X_df),
                dtype=np.float64,
            )

            if X_transformed.shape != (1, 42):
                raise PredictionError(
                    "Unexpected transformed Dynamic feature shape."
                )

            model_classes = list(estimator.classes_)

            if set(model_classes) != set(self.classes):
                raise PredictionError(
                    "Dynamic estimator class order does not match expected classes."
                )

            class_index = model_classes.index(class_name)

            # Create and cache one TreeExplainer for the whole forest.
            if self._dynamic_tree_explainer is None:
                self._dynamic_tree_explainer = shap.TreeExplainer(
                    estimator,
                    model_output="raw",
                )

            explainer = self._dynamic_tree_explainer

            shap_values = explainer.shap_values(
                X_transformed,
                check_additivity=False,
            )

            # SHAP 0.54 may return:
            # (samples, features, classes), or a list per class.
            if isinstance(shap_values, list):
                if len(shap_values) != len(model_classes):
                    raise PredictionError(
                        "Unexpected Dynamic SHAP class output."
                    )

                class_values = np.asarray(
                    shap_values[class_index],
                    dtype=np.float64,
                ).reshape(-1)

            else:
                values = np.asarray(
                    shap_values,
                    dtype=np.float64,
                )

                if values.ndim == 3:
                    if values.shape[0] != 1:
                        raise PredictionError(
                            "Unexpected Dynamic SHAP sample count."
                        )

                    if values.shape[1] == len(features):
                        class_values = values[0, :, class_index]
                    elif values.shape[2] == len(features):
                        class_values = values[0, class_index, :]
                    else:
                        raise PredictionError(
                            "Unexpected Dynamic SHAP feature dimension."
                        )

                elif values.ndim == 2 and values.shape[0] == 1:
                    if len(model_classes) != 1:
                        raise PredictionError(
                            "Dynamic SHAP output is missing class dimension."
                        )
                    class_values = values[0]

                else:
                    raise PredictionError(
                        "Unsupported Dynamic SHAP output shape."
                    )

            class_values = np.asarray(
                class_values,
                dtype=np.float64,
            ).reshape(-1)

            if len(class_values) != len(features):
                raise PredictionError(
                    "Dynamic TreeSHAP returned an unexpected feature count."
                )

            # Random Forest raw output is the per-class probability.
            expected_values = np.asarray(
                explainer.expected_value,
                dtype=np.float64,
            ).reshape(-1)

            if len(expected_values) != len(model_classes):
                raise PredictionError(
                    "Unexpected Dynamic SHAP base-value shape."
                )

            base_value = float(expected_values[class_index])

            reconstructed_probability = (
                base_value + float(class_values.sum())
            )

            actual_probabilities = estimator.predict_proba(
                X_transformed
            )[0]

            actual_probability = float(
                actual_probabilities[class_index]
            )

            if not np.isclose(
                reconstructed_probability,
                actual_probability,
                rtol=1e-5,
                atol=1e-5,
            ):
                raise PredictionError(
                    "Dynamic TreeSHAP reconstruction does not match "
                    "the Random Forest class probability."
                )

            # Return only positive contributions to the selected threat.
            positive_indices = np.flatnonzero(
                class_values > 0
            )

            ranked_indices = sorted(
                positive_indices.tolist(),
                key=lambda index: class_values[index],
                reverse=True,
            )[:top_k]

            explanation_features = []

            for index in ranked_indices:
                feature_name = features[index]

                explanation_features.append({
                    "name": feature_name,
                    "description": get_dynamic_feature_description(
                        feature_name
                    ),
                    "shap_value": float(class_values[index]),
                    "direction": "increases",
                })

            return {
                "method": "TreeSHAP",
                "class": class_name,
                "score_type": "class_probability",
                "class_probability": actual_probability,
                "base_value": base_value,
                "reconstruction_error": float(
                    abs(
                        reconstructed_probability
                        - actual_probability
                    )
                ),
                "section_title": "Factors increasing dynamic risk",
                "features": explanation_features,
            }

        except PredictionError:
            raise
        except Exception as exc:
            raise PredictionError(
                f"Dynamic TreeSHAP explanation failed: {exc}"
            ) from exc

    
    def predict_dynamic(self, dynamic_data):
        """Run Dynamic Joblib inference using exactly 42 features."""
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

            raw_probabilities = self.dynamic_model.predict_proba(
                X_df
            )[0]

            model_classes = list(self.dynamic_model.classes_)

            if set(model_classes) != set(self.classes):
                raise PredictionError(
                    "Dynamic model class order does not match expected classes."
                )

            class_index = {
                name: index
                for index, name in enumerate(model_classes)
            }

            probabilities = np.asarray([
                raw_probabilities[class_index[name]]
                for name in self.classes
            ])

            probabilities = self._validate_probabilities(
                probabilities,
                len(self.classes),
                "Dynamic ML",
            )


            label = self.classes[int(np.argmax(probabilities))]

            result = self._format_result(
                label,
                probabilities,
                self.classes,
            )

            # Select the highest-probability threat class,
            # excluding benign.
            threat_probabilities = {
                name: float(probabilities[self.classes.index(name)])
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
                        top_k=10,
                    )
                    result["explanation_error"] = None

                except PredictionError as exc:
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

    def predict_meta(self, static_result, dynamic_result):
        """Combine valid Static and Dynamic probabilities."""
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

            labels, probability_output = self.meta_session.run(
                ["output_label", "output_probability"],
                {"X": meta_input},
            )

            label = str(labels[0])

            if label not in self.classes:
                raise PredictionError(
                    f"Meta-Classifier returned unknown class: {label}"
                )

            if not isinstance(probability_output, list):
                raise PredictionError(
                    "Unexpected Meta probability output format."
                )

            if len(probability_output) != 1:
                raise PredictionError(
                    "Meta-Classifier returned an unexpected batch size."
                )

            probability_map = probability_output[0]

            probabilities = self._validate_probabilities(
                [
                    probability_map[name]
                    for name in self.classes
                ],
                4,
                "Meta-Classifier",
            )

            return self._format_result(
                label,
                probabilities,
                self.classes,
            )

        except PredictionError:
            raise
        except Exception as exc:
            raise PredictionError(
                f"Meta inference failed: {exc}"
            ) from exc


    def predict_all(self, static_data, dynamic_data=None):
        """
        Coordinate Static, Dynamic and Meta inference according
        to the Static Risk decision.

        Dynamic data must only be supplied after Dynamic Analysis
        has actually completed successfully.
        """
        result = {
            "stage": "starting",
            "decision": "unknown",
            "static": None,
            "dynamic": None,
            "meta": None,
            "errors": {},
        }

        # Stage 1: Static inference always runs first.
        try:
            static_result = self.predict_static(static_data)
            result["static"] = static_result
        except Exception as exc:
            result["stage"] = "static_failed"
            result["decision"] = "unknown"
            result["errors"]["static"] = str(exc)
            return result

        static_decision = static_result["decision"]
        result["static_risk"] = static_result["static_risk"]

        # Stage 2A: Low Static Risk - do not run Dynamic or Meta.
        if static_decision == "static_only":
            result["stage"] = "static_complete"
            result["decision"] = "static_only"
            return result

        # Stage 2B: Very high Static Risk - do not run Dynamic or Meta.
        if static_decision == "high_risk_block_dynamic":
            result["stage"] = "high_static_risk"
            result["decision"] = "ask_user"
            return result

        # Stage 2C: Medium Static Risk requires Dynamic Analysis.
        if static_decision != "continue_dynamic":
            result["stage"] = "static_decision_invalid"
            result["decision"] = "unknown"
            result["errors"]["static"] = (
                f"Unexpected Static decision: {static_decision}"
            )
            return result

        # Dynamic analysis has not been supplied yet.
        # The caller must perform it after receiving the Static result.
        if dynamic_data is None:
            result["stage"] = "awaiting_dynamic"
            result["decision"] = "pending_dynamic"
            return result

        # Stage 3: Dynamic inference.
        try:
            dynamic_result = self.predict_dynamic(dynamic_data)
            result["dynamic"] = dynamic_result
        except Exception as exc:
            result["stage"] = "dynamic_failed"
            result["decision"] = "unknown"
            result["errors"]["dynamic"] = str(exc)
            return result

        # Stage 4: Meta inference only when both predictions exist.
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

        # Stage 5: Final decision from Meta-Classifier.
        result["stage"] = "analysis_complete"
        result["decision"] = (
            "dangerous"
            if meta_result["label"] in self.THREAT_CLASSES
            else "benign"
        )

        return result