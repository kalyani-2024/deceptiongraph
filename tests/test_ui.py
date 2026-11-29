"""The web interface and the API views behind it."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from deceptiongraph.api.app import create_app
from deceptiongraph.config import Settings

from conftest import DATA_DIR

CAMPUS = DATA_DIR / "campus.yaml"


@pytest.fixture
def client():
    return TestClient(create_app(Settings(network_path=CAMPUS)))


class TestStaticInterface:
    def test_root_redirects_to_the_interface(self, client):
        response = client.get("/", follow_redirects=False)
        assert response.status_code in (302, 307)
        assert response.headers["location"] == "/ui/"

    @pytest.mark.parametrize("asset,marker", [
        ("/ui/", "<title>DeceptionGraph</title>"),
        ("/ui/app.js", "function computeLayout"),
        ("/ui/app.css", "--accent"),
    ])
    def test_assets_are_served(self, client, asset, marker):
        response = client.get(asset)
        assert response.status_code == 200
        assert marker in response.text


class TestViews:
    def test_networks_lists_the_bundled_files(self, client):
        labels = {n["label"] for n in client.get("/networks").json()["networks"]}
        assert {"campus", "enterprise"} <= labels
        assert sum(n["default"] for n in client.get("/networks").json()["networks"]) == 1

    def test_extra_network_directories(self, client, tmp_path, monkeypatch):
        twin = tmp_path / "lanl" / "prepared"
        twin.mkdir(parents=True)
        (twin / "network.yaml").write_text(CAMPUS.read_text(encoding="utf-8"), encoding="utf-8")
        monkeypatch.setenv("DG_NETWORK_DIRS", str(tmp_path / "lanl"))
        labels = {n["label"] for n in client.get("/networks").json()["networks"]}
        assert "lanl/prepared" in labels

    def test_graph_before_and_after_deployment(self, client):
        graph = client.get("/graph").json()
        assert len(graph["nodes"]) == 17  # 16 hosts + INTERNET
        assert graph["nodes"][0]["id"] == "INTERNET"
        assert {n["layer"] for n in graph["nodes"]} == {0, 1, 2, 3}
        assert graph["worst_path"][0] == "INTERNET"
        assert graph["decoys"] == [] and not graph["deployed"] and not graph["live"]

        client.post("/deception/deploy", json={"budget": 3})
        graph = client.get("/graph").json()
        assert len(graph["decoys"]) == 3 and graph["deployed"]

    def test_edges_are_capped_but_keep_the_worst_path(self, client):
        graph = client.get("/graph", params={"max_edges": 10}).json()
        assert len(graph["edges"]) == 10 and graph["edges_total"] > 10
        kept = {(e["source"], e["target"]) for e in graph["edges"]}
        worst = graph["worst_path"]
        assert set(zip(worst, worst[1:])) <= kept

    def test_host_detail(self, client):
        host = client.get("/hosts/web-pub").json()
        assert host["exposure"] == "INTERNET"
        assert host["services"] and host["next_hops"]
        assert host["risk"]["best_path"]["nodes"][-1] == "web-pub"
        assert client.get("/hosts/nope").status_code == 404

    def test_simulate_runs_through_the_live_loop(self, client):
        run = client.post("/simulate", json={"seed": 3}).json()
        assert run["actor_id"] == "sim-1"
        assert run["steps"] and run["steps"][0]["source"] == "INTERNET"
        assert run["result"]["path"][0] == "INTERNET"
        graph = client.get("/graph").json()
        assert graph["live"] and graph["deployed"]  # deployed on demand
        assert set(graph["compromised"]) == set(run["result"]["path"][1:])
        second = client.post("/simulate", json={"seed": 4, "adversary": "learning"}).json()
        assert second["actor_id"] == "sim-2"

    def test_simulate_rejects_an_unknown_adversary(self, client):
        assert client.post("/simulate", json={"adversary": "psychic"}).status_code == 422

    def test_experiments_take_an_adversary(self, client):
        body = client.post("/experiments", json={"trials": 5, "budget": 1,
                                                 "arms": ["random", "attack-path"],
                                                 "adversary": "cautious"}).json()
        assert body["adversary"] == "cautious"
        bad = client.post("/experiments", json={"trials": 5, "adversary": "psychic"})
        assert bad.status_code == 422
