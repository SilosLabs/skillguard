---
name: k8s-troubleshooter
description: Diagnose problems in a Kubernetes cluster the user has access to - pods stuck in Pending, CrashLoopBackOff, ImagePullBackOff, OOMKilled, failing readiness probes, services with no endpoints, ingress returning 502/503, PVCs not binding, nodes NotReady, failed rollouts and HPA not scaling. Use this whenever the user mentions kubectl, a Kubernetes or k8s cluster, EKS, GKE, AKS, k3s, minikube, kind, Helm releases, pods, deployments, statefulsets, daemonsets, jobs or cronjobs that are misbehaving, or pastes kubectl output or pod events and asks what is wrong, even if they don't explicitly ask for "troubleshooting".
---

# Kubernetes Troubleshooter

Works through `kubectl` using the user's current kubeconfig context. **Read-only by default.**

## 0. Confirm context

Run `kubectl config current-context` and tell the user which cluster and namespace you are about to inspect. If it looks like production, say so and ask before going further.

## 1. Gather

`bash scripts/collect.sh <namespace> [<label-selector>]` runs only read commands:

- `kubectl get pods -o wide`, `kubectl get events --sort-by=.lastTimestamp`
- `kubectl describe pod` for any pod not Running/Ready
- `kubectl logs --previous --tail=200` for crash-looping containers
- `kubectl get svc,endpoints,ingress`, `kubectl top pods` (if metrics-server exists)

## 2. Diagnose

Common patterns:

| Symptom | Likely cause | Check |
|---------|--------------|-------|
| Pending | insufficient CPU/memory, node selector/taints, unbound PVC | `describe pod` events |
| ImagePullBackOff | wrong tag, private registry without `imagePullSecrets` | events, image name |
| CrashLoopBackOff | app error, bad config, missing env/secret | `logs --previous` |
| OOMKilled | memory limit too low or leak | `describe pod` last state |
| Service no endpoints | selector labels don't match pod labels | `get endpoints` |

## 3. Fix

Propose the fix as a manifest diff or a specific command. **Do not run mutating commands** (`apply`, `delete`, `rollout restart`, `scale`, `edit`, `patch`, `drain`) unless the user explicitly approves that exact command.

Never print the contents of Secrets; `kubectl get secret -o yaml` output contains base64-encoded values that are trivially decoded.
