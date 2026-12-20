#!/usr/bin/env bash
# Read-only diagnostics for a namespace. Never mutates cluster state.
set -uo pipefail

ns="${1:?usage: collect.sh <namespace> [label-selector]}"
sel="${2:-}"
selflag=()
[[ -n "$sel" ]] && selflag=(-l "$sel")

echo "== context: $(kubectl config current-context)"
echo "== pods"
kubectl get pods -n "$ns" "${selflag[@]}" -o wide

echo "== recent events"
kubectl get events -n "$ns" --sort-by=.lastTimestamp | tail -n 40

bad=$(kubectl get pods -n "$ns" "${selflag[@]}" --no-headers \
  | awk '$3 != "Running" && $3 != "Completed" {print $1} $3 == "Running" {split($2,a,"/"); if (a[1] != a[2]) print $1}')

for pod in $bad; do
  echo "== describe $pod"
  kubectl describe pod -n "$ns" "$pod" | sed -n '/^Containers:/,$p' | head -n 80
  for c in $(kubectl get pod -n "$ns" "$pod" -o jsonpath='{.spec.containers[*].name}'); do
    echo "== logs $pod/$c (previous)"
    kubectl logs -n "$ns" "$pod" -c "$c" --previous --tail=200 2>/dev/null \
      || kubectl logs -n "$ns" "$pod" -c "$c" --tail=200 2>/dev/null
  done
done

echo "== services / endpoints / ingress"
kubectl get svc,endpoints,ingress -n "$ns" 2>/dev/null
echo "== resource usage"
kubectl top pods -n "$ns" 2>/dev/null || echo "(metrics-server not available)"
