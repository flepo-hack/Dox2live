"""Checks for v87: keyless web indexes and the --type name target."""

import asyncio
import contextlib
import io
import unittest
from unittest import mock

import Tdox


class ParseTests(unittest.TestCase):

    def test_parse_ddg_instant_abstract_and_related_topics(self):
        data = {
            "Heading": "Geoffrey Hinton",
            "AbstractText": "Geoffrey Hinton is a computer scientist.",
            "AbstractURL": "https://en.wikipedia.org/wiki/Geoffrey_Hinton",
            "RelatedTopics": [
                {"Text": "Deep learning - A field of machine learning.",
                 "FirstURL": "https://duckduckgo.com/Deep_learning"},
                {"Name": "Group", "Topics": [
                    {"Text": "Nobel Prize - A prize.",
                     "FirstURL": "https://duckduckgo.com/Nobel_Prize"}]},
            ],
        }
        rows = Tdox.parse_ddg_instant(data)
        titles = [row["title"] for row in rows]
        self.assertEqual(titles,
                         ["Geoffrey Hinton", "Deep learning", "Nobel Prize"])
        self.assertTrue(rows[0]["url"].startswith("https://"))
        self.assertEqual(Tdox.parse_ddg_instant(None), [])

    def test_parse_wikipedia_search_strips_html(self):
        data = {"query": {"search": [
            {"title": "Geoffrey Hinton",
             "snippet": '<span class="searchmatch">Geoffrey</span> Hinton is'},
        ]}}
        rows = Tdox.parse_wikipedia_search(data)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["title"], "Geoffrey Hinton")
        self.assertNotIn("<span", rows[0]["snippet"])
        self.assertIn("Geoffrey_Hinton", rows[0]["url"])

    def test_parse_wikidata_search(self):
        data = {"search": [{"id": "Q34253", "label": "Linus Torvalds",
                            "description": "Finnish software engineer"}]}
        rows = Tdox.parse_wikidata_search(data)
        self.assertEqual(rows[0]["id"], "Q34253")
        self.assertEqual(rows[0]["url"],
                         "https://www.wikidata.org/wiki/Q34253")

    def test_parse_bluesky_actors(self):
        data = {"actors": [{"handle": "geoffreyhinton.bsky.social",
                            "displayName": "",
                            "description": "", "followersCount": 4}]}
        rows = Tdox.parse_bluesky_actors(data)
        self.assertEqual(rows[0]["handle"], "geoffreyhinton.bsky.social")
        self.assertEqual(rows[0]["url"],
                         "https://bsky.app/profile/geoffreyhinton.bsky.social")

    def test_parse_github_users_search(self):
        data = {"items": [{"login": "octocat", "html_url":
                           "https://github.com/octocat",
                           "type": "User"}]}
        rows = Tdox.parse_github_users_search(data)
        self.assertEqual(rows, [{"login": "octocat",
                                 "url": "https://github.com/octocat",
                                 "kind": "User"}])

    def test_parse_orcid_search(self):
        data = {"expanded-result": [{
            "orcid-id": "0000-0002-8063-7209",
            "given-names": "Geoffrey", "family-names": "Hinton",
            "credit-name": None, "institution-name": ["University of Toronto"],
        }]}
        rows = Tdox.parse_orcid_name_rows(data)
        self.assertEqual(rows[0]["name"], "Geoffrey Hinton")
        self.assertEqual(rows[0]["url"],
                         "https://orcid.org/0000-0002-8063-7209")
        self.assertEqual(rows[0]["institutions"], ["University of Toronto"])


class WebSearchTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, no_banner=True)

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    async def test_web_search_hits_are_leads_not_card_values(self):
        async def fake_json(session, url, **kwargs):
            if "duckduckgo" in url:
                return {"Heading": "Alice Example",
                        "AbstractText": "Alice Example is a tester.",
                        "AbstractURL": "https://example.org/alice",
                        "RelatedTopics": [
                            {"Text": "Canadian socialists - unrelated",
                             "FirstURL": "https://duckduckgo.com/c/Canada"}]}
            if "wikipedia" in url:
                return {"query": {"search": [
                    {"title": "Alice Example", "snippet": "Alice Example"}]}}
            if "wikidata" in url:
                return {"search": [{"id": "Q1", "label": "Alice Example",
                                    "description": "test person"}]}
            if "bsky" in url:
                return {"actors": [
                    {"handle": "alice.example", "displayName": "Alice Example",
                     "description": "tester", "followersCount": 2},
                    {"handle": "other.bsky.social", "displayName": "Bob",
                     "description": "someone else"}]}
            return {"items": [{"login": "alice", "type": "User",
                               "html_url": "https://github.com/alice"}]}

        stream = Tdox.Stream()
        with mock.patch.object(Tdox, "_json_page", new=fake_json):
            hits = await Tdox.web_search_pass(None, "Alice Example", stream)
        sources = {hit.source for hit in hits}
        self.assertTrue({"ddg-instant", "wikipedia", "wikidata",
                         "bluesky-search", "github-search"} <= sources)
        for hit in hits:
            self.assertTrue(hit.extra.get("search_only"))
            self.assertTrue(hit.extra.get("weak_link"))
            self.assertEqual(hit.kind, "web-result")
        titles = [hit.title for hit in hits if hit.source == "ddg-instant"]
        self.assertNotIn("Canadian socialists", titles)
        actors = [hit.title for hit in hits
                  if hit.source == "bluesky-search"]
        self.assertEqual(len(actors), 1)
        self.assertIn("Alice Example", actors[0])

        case = Tdox.Case("c-web", "Alice Example", "name", "2026-12-20")
        case.hits = hits
        dossier = Tdox.build_identity(case)
        self.assertEqual(dossier["names"], [])
        self.assertEqual(dossier["links"], [])
        self.assertEqual(dossier["emails"], [])

    async def test_web_search_records_unavailable_sources(self):
        async def fake_json(session, url, **kwargs):
            if "wikipedia" in url:
                return None
            if "duckduckgo" in url:
                return {"AbstractText": "Alice is a person.",
                        "Heading": "Alice", "AbstractURL": ""}
            if "wikidata" in url:
                return {"search": []}
            if "bsky" in url:
                return {"actors": []}
            return {"items": []}

        stream = Tdox.Stream()
        with mock.patch.object(Tdox, "_json_page", new=fake_json):
            hits = await Tdox.web_search_pass(None, "Alice", stream)
        self.assertEqual(len(hits), 1)
        self.assertIn("wikipedia", stream.skipped)
        self.assertIn("no answer", stream.skipped["wikipedia"])
        self.assertNotIn("ddg-instant", stream.skipped)

    async def test_offline_web_search_returns_nothing(self):
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, offline=True)
        hits = await Tdox.web_search_pass(None, "Alice", Tdox.Stream())
        self.assertEqual(hits, [])

    async def test_orcid_name_search_keeps_exact_name_only(self):
        async def fake_json(session, url, **kwargs):
            self.assertEqual(kwargs["params"]["q"],
                             "family-name:Hinton AND given-names:Geoffrey")
            return {"expanded-result": [
                {"orcid-id": "0000-0002-8063-7209",
                 "given-names": "Geoffrey", "family-names": "Hinton",
                 "credit-name": None, "institution-name": ["Toronto"]},
                {"orcid-id": "0009-0008-2326-5526",
                 "given-names": "Nils", "family-names": "Hinton",
                 "credit-name": None, "institution-name": []},
            ]}

        stream = Tdox.Stream()
        with mock.patch.object(Tdox, "_json_page", new=fake_json):
            hits = await Tdox.orcid_name_search(
                None, "Geoffrey Hinton", stream)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].source, "orcid")
        self.assertEqual(hits[0].title, "Geoffrey Hinton")
        self.assertEqual(hits[0].url,
                         "https://orcid.org/0000-0002-8063-7209")
        self.assertEqual(hits[0].extra["orcid"], "0000-0002-8063-7209")
        self.assertFalse(hits[0].extra.get("search_only"))

    async def test_name_pass_combines_github_orcid_and_web(self):
        calls = []

        async def fake_person(session, name, stream, limiter=None):
            calls.append("github")
            return [Tdox.Hit("github-name", "identity", "alice",
                             extra={"name": "Alice Example"})]

        async def fake_orcid(session, name, stream, limiter=None):
            calls.append("orcid")
            return [Tdox.Hit("orcid", "candidate", "Alice Example")]

        async def fake_web(session, name, stream, limiter=None,
                           name_mode=False):
            calls.append(("web", name_mode))
            return [Tdox.Hit("wikipedia", "web-result", "Alice Example",
                             extra={"search_only": True})]

        stream = Tdox.Stream()
        with mock.patch.object(Tdox, "person_name_search",
                               new=fake_person), \
                mock.patch.object(Tdox, "orcid_name_search",
                                  new=fake_orcid), \
                mock.patch.object(Tdox, "web_search_pass", new=fake_web):
            hits = await Tdox.name_pass(None, "Alice Example", stream)
        self.assertEqual([hit.source for hit in hits],
                         ["github-name", "orcid", "wikipedia"])
        self.assertIn("github", calls)
        self.assertIn("orcid", calls)
        self.assertIn(("web", True), calls)


class NameTargetTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.old_cfg = Tdox.CFG
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, no_banner=True)

    def tearDown(self):
        Tdox.CFG = self.old_cfg

    def test_validate_target_name(self):
        self.assertEqual(Tdox.validate_target("Geoffrey Hinton", "name"),
                         "Geoffrey Hinton")
        self.assertEqual(Tdox.validate_target("Matti Meikäläinen", "name"),
                         "Matti Meikäläinen")
        for bad in ("A", "12345", "bad<script>", ""):
            with self.assertRaises(ValueError):
                Tdox.validate_target(bad, "name")

    def test_parse_args_accepts_type_name(self):
        cfg = Tdox.parse_args(["Geoffrey Hinton", "--type", "name"])
        self.assertEqual(cfg.target_type, "name")
        self.assertEqual(cfg.target, "Geoffrey Hinton")

    def test_toolkit_exposes_web_and_name(self):
        self.assertEqual(Tdox.TOOLKIT["name"]["kinds"], ("name",))
        self.assertIn("name", Tdox.TOOLKIT["web"]["kinds"])
        self.assertIn("username", Tdox.TOOLKIT["web"]["kinds"])
        self.assertNotIn("hibp_api_key", Tdox.TOOLKIT["web"]["help"])

    async def test_run_case_name_branch_sets_coverage(self):
        Tdox.CFG = Tdox.Config(quiet=True, cache_ttl=0, no_banner=True,
                               offline=True)
        case, stream = await Tdox.run_case("Geoffrey Hinton", "name")
        self.assertEqual(case.target_type, "name")
        self.assertEqual(case.hits, [])
        self.assertEqual(case.coverage["sites_total"], 0)
        self.assertEqual(stream.total, 0)


if __name__ == "__main__":
    unittest.main()
