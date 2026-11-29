from django.test import TestCase
from rest_framework.test import APIClient

from gt_admin.models import AdminAuditLog
from gt_admin.watermark_layers import split_fields, split_text_two_layers
from gt_auth.models import RoleMember
from gt_auth.test_support import add_key, authenticate, make_user


def _reconstruct(payload):
    items = sorted(payload["layers"][0] + payload["layers"][1], key=lambda pair: pair[0])
    indices = [idx for idx, _ in items]
    assert indices == list(range(payload["len"]))
    return "".join(ch for _, ch in items)


class WatermarkLayersUnitTests(TestCase):
    def test_split_text_two_layers_invariants(self):
        for sample in ("", "A", "AB", "ABCDEF", "张三·stu_2026@st.shou.edu.cn"):
            with self.subTest(sample=sample):
                payload = split_text_two_layers(sample)
                self.assertEqual(payload["v"], 1)
                self.assertEqual(payload["len"], len(sample))
                self.assertEqual(len(payload["layers"]), 2)
                self.assertEqual(_reconstruct(payload), sample)
                idx0 = {idx for idx, _ in payload["layers"][0]}
                idx1 = {idx for idx, _ in payload["layers"][1]}
                self.assertEqual(idx0 & idx1, set())
                if len(sample) >= 2:
                    self.assertTrue(len(idx0) > 0 and len(idx1) > 0)

    def test_split_text_randomness(self):
        outputs = {
            tuple(tuple(pair) for pair in split_text_two_layers("ABCDEFGHIJKL")["layers"][0])
            for _ in range(12)
        }
        self.assertGreater(len(outputs), 1)

    def test_split_fields_skips_empty_values(self):
        result = split_fields({"username": "alice", "real_name": "", "email": None}, ("username", "real_name", "email"))
        self.assertEqual(set(result), {"username"})
        self.assertEqual(_reconstruct(result["username"]), "alice")


class WatermarkAdminViewsAndTamperTests(TestCase):
    def setUp(self):
        self.admin, self.admin_role = make_user(username="wm_admin", roles=("admin_user", "admin_role"))
        self.target, self.target_role = make_user(username="wm_target", roles=())
        self.client = APIClient()
        key1, _ = add_key(self.admin)
        add_key(self.admin)
        authenticate(self.client, self.admin, self.admin_role, key=key1)

    def test_admin_user_and_role_endpoints_attach_wm_layers(self):
        users_resp = self.client.get("/admin/user/")
        self.assertEqual(users_resp.status_code, 200)
        rows = users_resp.data["results"] if isinstance(users_resp.data, dict) else users_resp.data
        target_row = next(row for row in rows if row["id"] == self.target.pk)
        self.assertEqual(_reconstruct(target_row["_wm_layers"]["username"]), self.target.username)
        self.assertEqual(_reconstruct(target_row["_wm_layers"]["real_name"]), self.target.real_name)

        detail_resp = self.client.get(f"/admin/user/{self.target.pk}/")
        self.assertEqual(detail_resp.status_code, 200)
        user_layers = detail_resp.data["user"]["_wm_layers"]
        self.assertEqual(_reconstruct(user_layers["username"]), self.target.username)
        self.assertEqual(_reconstruct(user_layers["email"]), self.target.email)

        roles_resp = self.client.get("/admin/role/")
        self.assertEqual(roles_resp.status_code, 200)
        role_rows = roles_resp.data["results"] if isinstance(roles_resp.data, dict) else roles_resp.data
        r_row = next(row for row in role_rows if row["id"] == self.target_role.pk)
        self.assertEqual(_reconstruct(r_row["_wm_layers"]["name"]), self.target_role.name)
        self.assertEqual(
            _reconstruct(r_row["_wm_layers"]["owner"]),
            f"{self.target.real_name}({self.target.username})",
        )

        extra, _ = make_user(username="wm_member", roles=())
        RoleMember.objects.create(user=extra, role=self.target_role, is_owner=False)

        role_detail = self.client.get(f"/admin/role/{self.target_role.pk}/")
        self.assertEqual(role_detail.status_code, 200)
        self.assertEqual(_reconstruct(role_detail.data["_wm_layers"]["name"]), self.target_role.name)
        self.assertEqual(
            _reconstruct(role_detail.data["_wm_layers"]["member_layers"][str(extra.pk)]),
            f"{extra.real_name}({extra.username})",
        )

    def test_watermark_tamper_endpoint_records_audit_for_admin_only(self):
        resp = self.client.post(
            "/security/watermark-tamper/",
            {"reasons": ["removed", "hidden:visible"], "path": "/admin/user/"},
            format="json",
        )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.data, {"ok": True})
        log = AdminAuditLog.objects.filter(actor_id=self.admin.pk, action="watermark_layer_tampered").latest("id")
        self.assertEqual(log.details["reasons"], ["removed", "hidden:visible"])
        self.assertEqual(log.details["path"], "/admin/user/")

        ordinary, ordinary_role = make_user(username="ordinary_user", roles=())
        ordinary_client = APIClient()
        authenticate(ordinary_client, ordinary, ordinary_role)
        denied = ordinary_client.post("/security/watermark-tamper/", {"reasons": ["removed"]}, format="json")
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(ordinary_client.get("/security/watermark/").status_code, 403)
        ordinary_info = ordinary_client.get("/user/info/")
        self.assertEqual(ordinary_info.status_code, 200)
        self.assertEqual(ordinary_info.data["watermark_id"], "")
        admin_info = self.client.get("/user/info/")
        self.assertEqual(admin_info.status_code, 200)
        self.assertRegex(admin_info.data["watermark_id"], r"^[0-9a-f]{24}$")
