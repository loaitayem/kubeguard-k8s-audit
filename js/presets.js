// All manifests are illustrative. The token in the first example is synthetic.
export const DEMO_SECRET = 'demo-rotate-token-999';

export const presets = [
  {
    id: 'insecure',
    label: 'Insecure Deployment + Hardcoded Secret',
    summary: 'A privileged web container exposes a literal credential and a NodePort exposes an admin port.',
    yaml: `apiVersion: apps/v1
kind: Deployment
metadata:
  name: example-web
spec:
  selector:
    matchLabels: {app: example-web}
  template:
    metadata:
      labels: {app: example-web}
    spec:
      containers:
        - name: web
          image: nginx:latest
          securityContext:
            privileged: true
          env:
            - name: API_TOKEN
              value: ${DEMO_SECRET}
---
apiVersion: v1
kind: Service
metadata:
  name: example-web
spec:
  type: NodePort
  selector: {app: example-web}
  ports:
    - name: admin
      port: 8080
      targetPort: 8080
`,
  },
  {
    id: 'rbac',
    label: 'Wildcard RBAC ClusterRole + HostPath DaemonSet',
    summary: 'A role allows every verb, resource and API group. A DaemonSet mounts a host directory and shares the host PID namespace.',
    yaml: `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: broad-reader
rules:
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]
---
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: example-node-agent
spec:
  selector:
    matchLabels: {app: example-node-agent}
  template:
    metadata:
      labels: {app: example-node-agent}
    spec:
      hostPID: true
      containers:
        - name: node-agent
          image: busybox:1.37.0
          command: ["sleep", "3600"]
          volumeMounts:
            - name: logs
              mountPath: /host-logs
      volumes:
        - name: logs
          hostPath:
            path: /var/log
            type: Directory
`,
  },
  {
    id: 'cronjob',
    label: 'CronJob Missing Limits/Probes',
    summary: 'The CronJob container lacks resource limits. The companion long-running Deployment lacks probes. ManifestLantern checks probes only on long-running workloads.',
    yaml: `apiVersion: batch/v1
kind: CronJob
metadata:
  name: example-report
spec:
  schedule: "0 * * * *"
  jobTemplate:
    spec:
      template:
        spec:
          restartPolicy: Never
          automountServiceAccountToken: false
          securityContext:
            runAsUser: 10001
            runAsNonRoot: true
            seccompProfile: {type: RuntimeDefault}
          containers:
            - name: reporter
              image: busybox:1.37.0
              command: ["echo", "report"]
              securityContext:
                allowPrivilegeEscalation: false
                readOnlyRootFilesystem: true
                capabilities: {drop: ["ALL"]}
              resources:
                requests: {cpu: 50m, memory: 32Mi}
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: example-listener
spec:
  selector:
    matchLabels: {app: example-listener}
  template:
    metadata:
      labels: {app: example-listener}
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsUser: 10001
        runAsNonRoot: true
        seccompProfile: {type: RuntimeDefault}
      containers:
        - name: listener
          image: busybox:1.37.0
          command: ["sleep", "3600"]
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: {drop: ["ALL"]}
          resources:
            requests: {cpu: 50m, memory: 32Mi}
            limits: {cpu: 100m, memory: 64Mi}
`,
  },
  {
    id: 'hardened',
    label: 'Hardened CIS-Compliant Deployment',
    summary: 'This sample illustrates CIS-aligned workload settings and passes the playground checks. A full CIS benchmark requires a cluster audit.',
    yaml: `apiVersion: apps/v1
kind: Deployment
metadata:
  name: example-worker
spec:
  selector:
    matchLabels: {app: example-worker}
  template:
    metadata:
      labels: {app: example-worker}
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsUser: 10001
        runAsNonRoot: true
        seccompProfile: {type: RuntimeDefault}
      containers:
        - name: worker
          image: busybox:1.37.0
          command: ["sleep", "3600"]
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: {drop: ["ALL"]}
          resources:
            requests: {cpu: 50m, memory: 32Mi}
            limits: {cpu: 100m, memory: 64Mi}
          livenessProbe:
            exec: {command: ["true"]}
          readinessProbe:
            exec: {command: ["true"]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: read-pod-status
rules:
  - apiGroups: [""]
    resources: ["pods/status"]
    verbs: ["get"]
`,
  },
];
