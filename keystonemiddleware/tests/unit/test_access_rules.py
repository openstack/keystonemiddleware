# Copyright 2019 SUSE LLC
#
# Licensed under the Apache License, Version 2.0 (the "License"); you may
# not use this file except in compliance with the License. You may obtain
# a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
# WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
# License for the specific language governing permissions and limitations
# under the License.

from unittest import mock

from keystonemiddleware import auth_token
from keystonemiddleware.auth_token import _path_matches
from keystonemiddleware.tests.unit import utils


class TestAccessRules(utils.BaseTestCase):
    def setUp(self):
        super().setUp()
        self._reset_pattern_caches()

    def _reset_pattern_caches(self):
        auth_token._compile_path_pattern.cache_clear()
        auth_token._WARNED_PATTERNS.clear()

    def _assert_bounded(self, request, pattern, expected=False):
        """Check the result and that the work is linear, not wall-clock."""
        budget = auth_token._MatchBudget(10**9)
        self.assertEqual(expected, _path_matches(request, pattern, budget))
        used = 10**9 - budget.remaining
        # per character: the live states plus their (small) closures
        per_char = 4 * len(auth_token._compile_path_pattern(pattern)[0]) + 4
        self.assertLessEqual(used, len(request) * per_char)
        self.assertFalse(budget.exhausted)
        return used

    def test_path_matches(self):
        good_matches = [
            ("/v2/servers", "/v2/servers"),
            ("/v2/servers/123", "/v2/servers/{server_id}"),
            ("/v2/servers/123/", "/v2/servers/{server_id}/"),
            ("/v2/servers/123", "/v2/servers/*"),
            ("/v2/servers/123/", "/v2/servers/*/"),
            ("/v2/servers/123", "/v2/servers/**"),
            ("/v2/servers/123/", "/v2/servers/**"),
            ("/v2/servers/123/456", "/v2/servers/**"),
            ("/v2/servers", "**"),
            ("/v2/servers/", "**"),
            ("/v2/servers/123", "**"),
            ("/v2/servers/123/456", "**"),
            ("/v2/servers/123/volume/456", "**"),
            ("/v2/servers/123/456", "/v2/*/*/*"),
            ("/v2/123/servers/466", "/v2/{project_id}/servers/{server_id}"),
            # Literal '.' in documented-style OpenStack paths
            ("/v2.1/servers", "/v2.1/servers"),
            ("/v2.1/servers/123/ips", "/v2.1/servers/*/ips"),
            ("/v2.1/servers/123/ips", "/v2.1/servers/{server_id}/ips"),
            ("/v2.1/foo/bar", "/v2.1/**"),
        ]
        for request, pattern in good_matches:
            self.assertTrue(_path_matches(request, pattern))
        bad_matches = [
            ("/v2/servers/someuuid", "/v2/servers"),
            ("/v2/servers//", "/v2/servers/{server_id}"),
            ("/v2/servers/123/", "/v2/servers/{server_id}"),
            ("/v2/servers/123/456", "/v2/servers/{server_id}"),
            ("/v2/servers/123/456", "/v2/servers/*"),
            ("/v2/servers", "v2/servers"),
            ("/v2/servers/123/456/789", "/v2/*/*/*"),
            ("/v2/servers/123/", "/v2/*/*/*"),
            ("/v2/servers/", "/v2/servers/{server_id}"),
            ("/v2/servers", "/v2/servers/{server_id}"),
            # Regex metacharacters in the pattern are literals, not regex
            ("/v2X1/servers", "/v2.1/servers"),
            ("/healthAcheck", "/health.check"),
            ("/api/v1", "/api/v1+"),
            ("/api/v1ABC", "/api/v1+"),
            ("/users/id/profile", "/users/(id)/profile"),
        ]
        for request, pattern in bad_matches:
            self.assertFalse(_path_matches(request, pattern))

    def test_path_matches_literal_metacharacters(self):
        # Patterns that look like regex still only match themselves.
        self.assertTrue(_path_matches("/health.check", "/health.check"))
        self.assertTrue(_path_matches("/api/v1+", "/api/v1+"))
        self.assertTrue(
            _path_matches("/users/(id)/profile", "/users/(id)/profile")
        )
        nested = "/((((((((((.+)+)+)+)+)+)+)+)+)+)!"
        self.assertTrue(_path_matches(nested, nested))

    def test_path_matches_nested_quantifiers_not_redos(self):
        # Before the fix this pattern caused catastrophic backtracking, so
        # a long non-matching request would effectively never return.
        pattern = "/((((((((((.+)+)+)+)+)+)+)+)+)+)!"
        request = "/" + ("a" * 30)
        self.assertFalse(_path_matches(request, pattern))

    def test_path_matches_stacked_wildcards_not_redos(self):
        # Runs of adjacent wildcards used to become stacked ".*" /
        # "[^/]+" quantifiers with polynomial backtracking on failure.
        request = (
            "/v2/servers/a1b2c3d4-e5f6-7890-abcd-ef1234567890/os-interface"
        )
        wilds = ("*" * 20, "*" * 40, "{a}" * 20, "{a}**" * 10, "**{a}" * 10)
        for wild in wilds:
            self._assert_bounded(request, f"/v2/servers/{wild}/detail")

    def test_path_matches_many_wildcards_not_redos(self):
        # Wildcards separated only by literals that the wildcards can also
        # match used to backtrack polynomially (O(n^k)).
        cases = (
            ("/" + "a" * 2000, "/" + "*a" * 50 + "b"),
            ("/a" * 1000, "/**/a" * 50 + "/b"),
            ("/" + "a/" * 1000, "/*" * 50 + "/x"),
        )
        for request, pattern in cases:
            self._assert_bounded(request, pattern)

    def test_path_matches_adjacent_wildcards_semantics(self):
        self.assertTrue(_path_matches("/a/xyz", "/a/{a}{b}"))
        self.assertFalse(_path_matches("/a/x", "/a/{a}{b}"))
        self.assertTrue(_path_matches("/a/b/c", "/a/****"))
        self.assertTrue(_path_matches("/a/x/y", "/a/{a}**"))
        # "{a}" must still consume a non-slash character first
        self.assertFalse(_path_matches("/a//y", "/a/{a}**"))
        self.assertTrue(_path_matches("/a/x/y/z", "/a/**{a}"))
        self.assertFalse(_path_matches("/a/x/y/", "/a/**{a}"))
        self.assertTrue(_path_matches("/a/x//y", "/a/**{a}**{b}"))
        self.assertFalse(_path_matches("/a/x//", "/a/**{a}**{b}"))

    def test_path_matches_adjacent_recursive_wildcards_collapsed(self):
        tokens = auth_token._compile_path_pattern("/" + "**" * 60 + "{a}")[0]
        self.assertEqual(3, len(tokens))
        self.assertTrue(_path_matches("/a/b/c", "/" + "**" * 60 + "{a}"))
        self.assertFalse(_path_matches("/a/b/", "/" + "**" * 60 + "{a}"))
        self._assert_bounded("/" + "a" * 5000 + "/", "/" + "**" * 60 + "{a}")

    def test_path_matches_long_path(self):
        # Long paths are fine as long as they stay within the work budget.
        self.assertTrue(_path_matches("/" + "a" * 100000, "/**"))
        self.assertTrue(_path_matches("/" + "a/" * 20000 + "b", "/**/b"))

    def test_path_matches_budget_exhausted(self):
        # Matching fails closed once the shared per-request budget is spent,
        # even for a rule that would match.
        budget = auth_token._MatchBudget(10)
        self.assertFalse(_path_matches("/" + "a" * 100, "/**", budget))
        self.assertTrue(budget.exhausted)
        self.assertFalse(_path_matches("/a", "/a", budget))
        # A fresh budget matches again.
        self.assertTrue(_path_matches("/a", "/a", auth_token._MatchBudget()))

    def test_path_matches_budget_shared_between_rules(self):
        # Many expensive rules cannot add up to unbounded work per request.
        request = "/a" * 2046 + "xb"
        pattern = "/**a" * 31 + "/b"
        budget = auth_token._MatchBudget()
        calls = 0
        while not budget.exhausted:
            self.assertFalse(_path_matches(request, pattern, budget))
            calls += 1
            self.assertLess(calls, 1000)
        # total work stays within the budget plus one character's worth
        self.assertGreaterEqual(budget.remaining, -(4 * 130))

    def test_path_matches_warns_about_former_regex_chars(self):
        pattern = "/v2/(servers|flavors)+"
        with mock.patch.object(auth_token._LOG, "warning") as warn:
            self._reset_pattern_caches()
            self.assertFalse(_path_matches("/v2/servers", pattern))
            self.assertTrue(_path_matches("/v2/(servers|flavors)+", pattern))
        warn.assert_called_once()
        with mock.patch.object(auth_token._LOG, "warning") as warn:
            self.assertTrue(_path_matches("/v2.1/servers", "/v2.1/servers"))
        warn.assert_not_called()

    def test_path_matches_stray_braces_ignored_with_warning(self):
        for pattern in ("/v2/{servers", "/v2/servers}", "/v2/}a{/servers"):
            with mock.patch.object(auth_token._LOG, "warning") as warn:
                self._reset_pattern_caches()
                tokens = auth_token._compile_path_pattern(pattern)[0]
            warn.assert_called_once()
            self.assertNotIn(("lit", "{"), tokens)
            self.assertNotIn(("lit", "}"), tokens)
        self.assertTrue(_path_matches("/v2/servers", "/v2/{servers"))
        self.assertTrue(_path_matches("/v2/servers", "/v2/servers}"))
        self.assertFalse(_path_matches("/v2/{servers", "/v2/{servers"))
        # Well-formed tags do not warn.
        with mock.patch.object(auth_token._LOG, "warning") as warn:
            self._reset_pattern_caches()
            self.assertTrue(_path_matches("/v2/a/b", "/v2/{id}/b"))
        warn.assert_not_called()

    def test_path_matches_recursive_wildcard_excludes_newline(self):
        # '**' used to be the regex '.*', which does not match newlines.
        self.assertTrue(_path_matches("/v2/a/b", "/v2/**"))
        self.assertFalse(_path_matches("/v2/a\nb", "/v2/**"))
        self.assertFalse(_path_matches("/v2/a\n", "/v2/**"))
        self.assertFalse(_path_matches("/v2/a\n", "/v2/a"))

    def test_path_matches_warns_about_former_regex_wildcards(self):
        for pattern in ("/v2/servers/.*", "/v2/servers/.+"):
            with mock.patch.object(auth_token._LOG, "warning") as warn:
                self._reset_pattern_caches()
                auth_token._compile_path_pattern(pattern)
            warn.assert_called_once()

    def test_path_matches_warns_once_even_if_cache_evicted(self):
        pattern = "/v2/(servers|flavors)+"
        with mock.patch.object(auth_token._LOG, "warning") as warn:
            for _ in range(3):
                auth_token._compile_path_pattern.cache_clear()
                _path_matches("/v2/servers", pattern)
        warn.assert_called_once()

    def test_path_matches_warning_count_is_bounded(self):
        with mock.patch.object(auth_token._LOG, "warning") as warn:
            for i in range(auth_token._MAX_WARNED_PATTERNS + 50):
                _path_matches("/a", f"/a+{i}")
        self.assertEqual(auth_token._MAX_WARNED_PATTERNS, warn.call_count)

    def test_path_matches_budget_charged_per_character(self):
        budget = auth_token._MatchBudget(1000)
        self.assertTrue(_path_matches("/" + "a" * 99, "/**", budget))
        # at least one unit per character, even with a single live state
        self.assertLessEqual(budget.remaining, 1000 - 100)

    def test_path_matches_worst_case_bounded(self):
        # A large request against the largest rule keystone allows.
        # Ends like the rule so that the cheap rejections do not apply.
        request = "/a" * 2046 + "xb"
        pattern = "/**a" * 31 + "/b"
        used = self._assert_bounded(request, pattern)
        self.assertGreater(used, 0)
        self.assertLess(used, auth_token._MATCH_BUDGET)
