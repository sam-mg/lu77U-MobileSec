#!/usr/bin/env python3
"""
Module: test_scan_routes

Purpose:
    The dashboard's scan API: starting a scan, reading and controlling it, its
    logs, and downloading its report as JSON, HTML or PDF.

Responsibilities:
    Pin each route's success and refusal paths through FastAPI's test client,
    with a stand-in job manager, so the HTTP contract the frontend relies on is
    checked without running an analysis.

Dependencies:
    pytest, FastAPI's TestClient and the scans router, with the job manager,
    store, readiness check and report renderers replaced.

Security considerations:
    The two attacker-influenced inputs are pinned: a local path must resolve
    inside the home directory, and a report filename built from the app's own
    name is reduced to safe characters before it reaches a Content-Disposition
    header.
"""

import io

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from lu77U_MobileSec.config import user_settings
from lu77U_MobileSec.report_generator import (
    pdf_generation_engine,
    report_renderer,
)
from lu77U_MobileSec.web import store
from lu77U_MobileSec.web.routes import scans

RESULT = {
    "application_info": {"app_name": "My App! v2"},
    "vulnerabilities": [],
}


class FakeJobs:
    """
    Purpose:
        The job manager the routes call, with one known scan.

    Attributes:
        meta: The known scan's metadata.
        running: Whether the known scan can be stopped or paused.
        resumable: Whether a resume succeeds.
        started: The (id, path) of every scan started.
        upload_dir: Where uploads are written, set by the fixture.
    """

    def __init__(self, status="running"):
        """
        Purpose:
            Start with one scan in the given state.

        Parameters:
            status: The known scan's status.
        """
        self.meta = {"id": "s1", "status": status, "filename": "app.apk"}
        self.running = status == "running"
        self.resumable = True
        self.started = []

    def get_meta(self, scan_id):
        """
        Purpose:
            Look up a scan.

        Parameters:
            scan_id: The scan.

        Returns:
            The metadata for the known scan, else None.
        """
        return self.meta if scan_id == "s1" else None

    def get_result(self, scan_id):
        """
        Purpose:
            Look up a scan's result.

        Parameters:
            scan_id: The scan.

        Returns:
            The result for the known scan, else None.
        """
        return RESULT if scan_id == "s1" else None

    def list_scans(self):
        """
        Purpose:
            List the scans.

        Returns:
            The known scan's metadata.
        """
        return [self.meta]

    def cancel_scan(self, unused_scan_id):
        """
        Purpose:
            Stop a scan.

        Parameters:
            unused_scan_id: The scan, unused.

        Returns:
            Whether it was running.
        """
        return self.running

    def pause_scan(self, unused_scan_id):
        """
        Purpose:
            Pause a scan.

        Parameters:
            unused_scan_id: The scan, unused.

        Returns:
            Whether it was running.
        """
        return self.running

    def resume_scan(self, unused_scan_id):
        """
        Purpose:
            Resume a scan.

        Parameters:
            unused_scan_id: The scan, unused.

        Returns:
            The configured outcome.
        """
        return self.resumable

    def stop_and_delete(self, unused_scan_id):
        """
        Purpose:
            Delete a scan.

        Parameters:
            unused_scan_id: The scan, unused.

        Returns:
            True.
        """
        return True

    def prepare_scan(self, filename):
        """
        Purpose:
            Reserve an id and a destination for an upload.

        Parameters:
            filename: The uploaded name.

        Returns:
            The new id and where to write the APK.
        """
        return "s2", self.upload_dir / filename

    def start_scan(self, scan_id, path):
        """
        Purpose:
            Record a scan being started.

        Parameters:
            scan_id: The scan.
            path: The APK.
        """
        self.started.append((scan_id, path))


@pytest.fixture
def jobs(tmp_path):
    """
    Purpose:
        A job manager whose uploads land in a temporary directory.

    Parameters:
        tmp_path: The upload directory.

    Returns:
        The job manager.
    """
    manager = FakeJobs()
    manager.upload_dir = tmp_path
    return manager


@pytest.fixture
def client(jobs, monkeypatch):
    """
    Purpose:
        A test client for the scans router with the analysis prerequisites met.

    Parameters:
        jobs: The job manager.
        monkeypatch: Marks the analysis ready.

    Returns:
        The client.
    """
    monkeypatch.setattr(
        scans, "get_analysis_status", lambda: {"ready_for_analysis": True}
    )
    app = FastAPI()
    app.include_router(scans.router)
    app.state.jobs = jobs
    return TestClient(app)


class TestReadingScans:
    """
    Purpose:
        Listing and reading scans.
    """

    def test_the_list_comes_from_the_job_manager(self, client):
        """
        Purpose:
            Pin the list response.

        Parameters:
            client: The test client.
        """
        assert client.get("/api/scans").json() == {
            "scans": [{"id": "s1", "status": "running", "filename": "app.apk"}]
        }

    def test_a_scan_is_returned_with_its_result(self, client):
        """
        Purpose:
            Pin that one scan comes back with its metadata and result.

        Parameters:
            client: The test client.
        """
        body = client.get("/api/scans/s1").json()
        assert body["meta"]["id"] == "s1" and body["result"] == RESULT

    @pytest.mark.parametrize(
        "method, url",
        [
            ("get", "/api/scans/nope"),
            ("get", "/api/scans/nope/logs"),
            ("get", "/api/scans/nope/logs/download"),
            ("post", "/api/scans/nope/stop"),
            ("post", "/api/scans/nope/pause"),
            ("post", "/api/scans/nope/resume"),
            ("delete", "/api/scans/nope"),
        ],
    )
    def test_an_unknown_scan_is_not_found(self, client, method, url):
        """
        Purpose:
            Pin that every route checks the scan exists before acting.

        Parameters:
            client: The test client.
            method: The HTTP method.
            url: The route.
        """
        response = getattr(client, method)(url)
        assert response.status_code == 404


class TestControllingScans:
    """
    Purpose:
        Stopping, pausing, resuming and deleting.
    """

    @pytest.mark.parametrize(
        "action, key", [("stop", "stopping"), ("pause", "pausing")]
    )
    def test_a_running_scan_can_be_stopped_or_paused(
        self, client, action, key
    ):
        """
        Purpose:
            Pin the acknowledgement for a running scan.

        Parameters:
            client: The test client.
            action: The control action.
            key: The acknowledgement's key.
        """
        assert client.post(f"/api/scans/s1/{action}").json() == {key: "s1"}

    @pytest.mark.parametrize("action", ["stop", "pause"])
    def test_a_finished_scan_cannot_be_stopped_or_paused(
        self, client, jobs, action
    ):
        """
        Purpose:
            Pin the refusal for a scan that is not running.

        Parameters:
            client: The test client.
            jobs: The job manager.
            action: The control action.
        """
        jobs.running = False
        assert client.post(f"/api/scans/s1/{action}").status_code == 400

    def test_only_a_paused_scan_resumes(self, client, jobs):
        """
        Purpose:
            Pin that resume needs a paused scan and reports a failed resume.

        Parameters:
            client: The test client.
            jobs: The job manager.
        """
        assert client.post("/api/scans/s1/resume").status_code == 400
        jobs.meta["status"] = "paused"
        assert client.post("/api/scans/s1/resume").json() == {"resuming": "s1"}
        jobs.resumable = False
        assert client.post("/api/scans/s1/resume").status_code == 400

    def test_a_scan_can_be_deleted(self, client):
        """
        Purpose:
            Pin the deletion acknowledgement.

        Parameters:
            client: The test client.
        """
        response = client.delete("/api/scans/s1")
        assert response.json() == {"deleted": "s1"}


class TestStartingScans:
    """
    Purpose:
        Creating a scan from an upload or a local path.
    """

    def test_an_upload_is_saved_and_started(self, client, jobs, tmp_path):
        """
        Purpose:
            Pin that an uploaded APK is written out and its scan started.

        Parameters:
            client: The test client.
            jobs: The job manager.
            tmp_path: Where the upload lands.
        """
        response = client.post(
            "/api/scans",
            files={
                "file": (
                    "demo.apk",
                    io.BytesIO(b"PK\x03\x04"),
                    "application/octet-stream",
                )
            },
        )
        assert response.json() == {"id": "s2"}
        assert jobs.started == [("s2", tmp_path / "demo.apk")]
        assert (tmp_path / "demo.apk").read_bytes() == b"PK\x03\x04"

    def test_a_non_apk_upload_is_refused(self, client, jobs):
        """
        Purpose:
            Pin the file-type check on uploads.

        Parameters:
            client: The test client.
            jobs: The job manager.
        """
        response = client.post(
            "/api/scans",
            files={"file": ("notes.txt", io.BytesIO(b"x"), "text/plain")},
        )
        assert response.status_code == 400 and jobs.started == []

    def test_a_path_outside_home_is_refused(self, client, jobs):
        """
        Purpose:
            Pin that a local path must resolve inside the home directory, so
            the endpoint cannot read any file on the machine.

        Parameters:
            client: The test client.
            jobs: The job manager.
        """
        response = client.post("/api/scans", data={"path": "/etc/hosts"})
        assert (
            response.status_code == 400 and "home directory" in response.text
        )
        assert jobs.started == []

    def test_nothing_to_scan_is_refused(self, client):
        """
        Purpose:
            Pin the error when neither an upload nor a path is given.

        Parameters:
            client: The test client.
        """
        assert client.post("/api/scans").status_code == 400

    def test_scanning_waits_for_the_prerequisites(self, client, monkeypatch):
        """
        Purpose:
            Pin that a scan is refused, with the readiness detail, until JADX
            and a provider are configured.

        Parameters:
            client: The test client.
            monkeypatch: Marks the analysis not ready.
        """
        monkeypatch.setattr(
            scans, "get_analysis_status", lambda: {"ready_for_analysis": False}
        )
        response = client.post("/api/scans", data={"path": "~/a.apk"})
        assert response.status_code == 400
        assert response.json()["detail"]["status"] == {
            "ready_for_analysis": False
        }


class TestLogs:
    """
    Purpose:
        Reading and downloading a scan's log.
    """

    def test_the_log_is_returned_with_its_persistence(
        self, client, monkeypatch, tmp_path
    ):
        """
        Purpose:
            Pin the log response and that persisted reflects the file on disk.

        Parameters:
            client: The test client.
            monkeypatch: Replaces the store.
            tmp_path: Holds the log file.
        """
        log = tmp_path / "s1.log"
        log.write_text("line\n")
        monkeypatch.setattr(
            store,
            "read_log",
            lambda unused_scan_id, unused_limit: [{"message": "line"}],
        )
        monkeypatch.setattr(store, "log_path", lambda unused_scan_id: log)
        assert client.get("/api/scans/s1/logs").json() == {
            "scan_id": "s1",
            "count": 1,
            "logs": [{"message": "line"}],
            "persisted": True,
        }
        download = client.get("/api/scans/s1/logs/download")
        assert (
            download.text == "line\n"
            and "s1-scan.log" in download.headers["content-disposition"]
        )

    def test_a_missing_log_file_is_not_found(
        self, client, monkeypatch, tmp_path
    ):
        """
        Purpose:
            Pin the download refusal when nothing was recorded.

        Parameters:
            client: The test client.
            monkeypatch: Replaces the store.
            tmp_path: Supplies a path that does not exist.
        """
        monkeypatch.setattr(
            store, "log_path", lambda unused_scan_id: tmp_path / "none.log"
        )
        assert client.get("/api/scans/s1/logs/download").status_code == 404


class TestReports:
    """
    Purpose:
        Downloading the report.
    """

    def test_json_is_the_result_under_a_safe_filename(self, client):
        """
        Purpose:
            Pin the JSON body and that the app's name is reduced to safe
            characters in the filename.

        Parameters:
            client: The test client.
        """
        response = client.get("/api/scans/s1/report/json")
        assert response.json() == RESULT
        assert (
            response.headers["content-disposition"]
            == 'attachment; filename="My_App__v2.json"'
        )

    def test_html_comes_from_the_renderer(self, client, monkeypatch):
        """
        Purpose:
            Pin that the HTML report is the renderer's output.

        Parameters:
            client: The test client.
            monkeypatch: Replaces the renderer.
        """
        monkeypatch.setattr(
            report_renderer,
            "render_report_html",
            lambda unused_result: "<html>report</html>",
        )
        response = client.get("/api/scans/s1/report/html")
        assert response.text == "<html>report</html>"
        assert response.headers["content-type"].startswith("text/html")

    def test_pdf_is_converted_from_the_html(self, client, monkeypatch):
        """
        Purpose:
            Pin that the PDF is the HTML report converted, without the default
            stylesheet.

        Parameters:
            client: The test client.
            monkeypatch: Enables PDFs and replaces the renderer and converter.
        """
        seen = []

        def convert(html, path, apply_default_css):
            """
            Purpose:
                Write a stand-in PDF and record the call.

            Parameters:
                html: The report HTML.
                path: Where to write.
                apply_default_css: Whether the default stylesheet was asked
                    for.

            Returns:
                True.
            """
            seen.append((html, apply_default_css))
            with open(path, "wb") as out:
                out.write(b"%PDF-1.7")
            return True

        monkeypatch.setattr(user_settings, "get_pdf_generation", lambda: True)
        monkeypatch.setattr(
            report_renderer,
            "render_report_html",
            lambda unused_result: "<html>r</html>",
        )
        monkeypatch.setattr(
            pdf_generation_engine, "convert_html_to_pdf", convert
        )
        response = client.get("/api/scans/s1/report/pdf")
        assert response.content == b"%PDF-1.7"
        assert seen == [("<html>r</html>", False)]

    def test_a_failed_conversion_is_a_server_error(self, client, monkeypatch):
        """
        Purpose:
            Pin the 500 when the PDF cannot be made.

        Parameters:
            client: The test client.
            monkeypatch: Enables PDFs and makes conversion fail.
        """
        monkeypatch.setattr(user_settings, "get_pdf_generation", lambda: True)
        monkeypatch.setattr(
            report_renderer,
            "render_report_html",
            lambda unused_result: "<html>r</html>",
        )
        monkeypatch.setattr(
            pdf_generation_engine,
            "convert_html_to_pdf",
            lambda unused_html, unused_path, unused_css: False,
        )
        assert client.get("/api/scans/s1/report/pdf").status_code == 500

    def test_pdf_respects_the_setting(self, client, monkeypatch):
        """
        Purpose:
            Pin that PDFs are refused when disabled in Settings.

        Parameters:
            client: The test client.
            monkeypatch: Disables PDFs.
        """
        monkeypatch.setattr(user_settings, "get_pdf_generation", lambda: False)
        assert client.get("/api/scans/s1/report/pdf").status_code == 400

    @pytest.mark.parametrize(
        "url", ["/api/scans/s1/report/docx", "/api/scans/nope/report/json"]
    )
    def test_an_unknown_format_or_scan_is_not_found(self, client, url):
        """
        Purpose:
            Pin the refusal for a format the API does not offer and a scan with
            no result.

        Parameters:
            client: The test client.
            url: The report route.
        """
        assert client.get(url).status_code == 404
