## Title
Runtime Container Vulnerability Scanning: From Static Image Checks to Continuous SOC-Ready Detection with Open-Source Tools

## Project task
Deploy a vulnerable containerized application in an isolated Kubernetes cluster. Install Trivy Operator and configure continuous scanning of running containers for CVEs and misconfigurations. Trigger a runtime alert with Falco and analyze the detected event. Aggregate findings in SecObserve and prioritize them by severity. Patch the image or apply mitigations, redeploy, and retest to confirm the findings are resolved.

## Technology stack
Kubernetes (kind / minikube), Docker, Helm, kubectl, Trivy Operator, Falco, SecObserve, Kubescape, Syft, Grype
