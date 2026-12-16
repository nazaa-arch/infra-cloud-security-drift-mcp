"""Unit tests for the zero-dependency lightweight YAML parser."""

from __future__ import annotations

import unittest

from drift_mcp.yaml_lite import load_yaml_documents


class TestYamlLite(unittest.TestCase):
    def test_multi_document_k8s_manifest(self) -> None:
        raw = """
        apiVersion: apps/v1
        kind: Deployment
        metadata:
          name: web # inline comment
          namespace: prod
        spec:
          template:
            spec:
              hostNetwork: false
              containers:
                - name: app
                  image: "nginx:1.27.1"
                  ports: [80, 443]
                  securityContext:
                    allowPrivilegeEscalation: false
                    capabilities:
                      drop:
                        - ALL
        ---
        apiVersion: rbac.authorization.k8s.io/v1
        kind: ClusterRoleBinding
        metadata:
          name: reader-binding
        roleRef:
          kind: ClusterRole
          name: view
        """
        docs = load_yaml_documents(raw)
        self.assertEqual(len(docs), 2)
        dep = docs[0]
        self.assertEqual(dep["kind"], "Deployment")
        self.assertEqual(dep["metadata"]["name"], "web")
        self.assertFalse(dep["spec"]["template"]["spec"]["hostNetwork"])
        container = dep["spec"]["template"]["spec"]["containers"][0]
        self.assertEqual(container["ports"], [80, 443])
        self.assertEqual(container["securityContext"]["capabilities"]["drop"], ["ALL"])
        self.assertEqual(docs[1]["roleRef"]["name"], "view")

    def test_json_fallback_and_inline_map(self) -> None:
        docs = load_yaml_documents('{"kind": "Pod", "apiVersion": "v1"}')
        self.assertEqual(len(docs), 1)
        self.assertEqual(docs[0]["kind"], "Pod")

        inline = load_yaml_documents("limits: {cpu: 500m, memory: 256Mi}\nenabled: true\ncount: 3")
        self.assertEqual(inline[0]["limits"], {"cpu": "500m", "memory": "256Mi"})
        self.assertTrue(inline[0]["enabled"])
        self.assertEqual(inline[0]["count"], 3)


if __name__ == "__main__":
    unittest.main()
