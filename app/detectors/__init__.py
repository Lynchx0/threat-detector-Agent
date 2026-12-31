from app.detectors.prompt_injection import PromptInjectionDetector
from app.detectors.secret_exfiltration import SecretExfiltrationDetector
from app.detectors.dependency_confusion import DependencyConfusionDetector
from app.detectors.unauthorized_shell import UnauthorizedShellDetector
from app.detectors.llm_data_exfiltration import LlmDataExfiltrationDetector

# The engine just iterates this list -- add a new detector by adding it here.
ALL_DETECTORS = [
    PromptInjectionDetector(),
    SecretExfiltrationDetector(),
    DependencyConfusionDetector(),
    UnauthorizedShellDetector(),
    LlmDataExfiltrationDetector(),
]

__all__ = ["ALL_DETECTORS"]
