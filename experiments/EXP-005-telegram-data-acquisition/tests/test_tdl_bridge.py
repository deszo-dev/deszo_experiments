import asyncio
import json
from pathlib import Path

from tdl_bridge import TdlBridge, TdlChat, _decode_dialogs, _extract_latest_qr


class FakeWriter:
    def __init__(self) -> None:
        self.writes: list[bytes] = []

    def write(self, value: bytes) -> None:
        self.writes.append(value)

    async def drain(self) -> None:
        return None


class ControlledStdout:
    def __init__(self, initial: list[bytes], final: list[bytes]) -> None:
        self.initial = list(initial)
        self.final = list(final)
        self.release = asyncio.Event()

    async def read(self, _: int) -> bytes:
        if self.initial:
            return self.initial.pop(0)
        if not self.release.is_set():
            await self.release.wait()
        if self.final:
            return self.final.pop(0)
        return b""


class FakeProcess:
    def __init__(self, *, stdout=None, output: bytes = b"", on_communicate=None) -> None:
        self.stdout = stdout
        self.stdin = FakeWriter()
        self.output = output
        self.on_communicate = on_communicate
        self.returncode = None

    async def wait(self) -> int:
        if self.returncode is None:
            self.returncode = 0
        return self.returncode

    async def communicate(self):
        if self.on_communicate:
            self.on_communicate()
        self.returncode = 0
        return self.output, b""

    def terminate(self) -> None:
        self.returncode = -15

    def kill(self) -> None:
        self.returncode = -9


def make_bridge(tmp_path: Path, process_factory) -> TdlBridge:
    executable = tmp_path / "tdl.exe"
    executable.write_bytes(b"fake")
    return TdlBridge(tmp_path, executable=executable, process_factory=process_factory)


def test_qr_login_loads_chats_after_success(tmp_path: Path) -> None:
    async def scenario() -> None:
        qr = "\n".join(["█" * 28 for _ in range(12)])
        stdout = ControlledStdout(
            [f"Scan QR\n{qr}\n\x1b[12A".encode("utf-8")],
            [b"Login successfully! ID: 1\n"],
        )
        login_process = FakeProcess(stdout=stdout)
        commands = []

        async def factory(_executable, *args, **_kwargs):
            commands.append(args)
            if "login" in args:
                return login_process
            if "ls" in args:
                return FakeProcess(
                    output=json.dumps(
                        [
                            {
                                "id": 101,
                                "type": "channel",
                                "visible_name": "Тестовый канал",
                                "username": "test_channel",
                            },
                            {
                                "id": 202,
                                "type": "group",
                                "visible_name": "Группа",
                                "username": "-",
                            },
                        ]
                    ).encode("utf-8")
                )
            raise AssertionError(args)

        bridge = make_bridge(tmp_path, factory)
        await bridge.start_qr_login()
        task = bridge.login_task
        await asyncio.sleep(0)

        assert bridge.auth_stage == "qr"
        assert bridge.login_qr_art == qr

        stdout.release.set()
        assert task is not None
        await task

        assert bridge.authenticated is True
        assert bridge.auth_stage == "chats"
        assert [chat.as_public() for chat in await bridge.list_chats()] == [
            {
                "key": "101",
                "title": "Тестовый канал",
                "type": "channel",
                "username": "test_channel",
            },
            {
                "key": "202",
                "title": "Группа",
                "type": "group",
                "username": None,
            },
        ]
        assert any("login" in command for command in commands)
        assert any("ls" in command for command in commands)

    asyncio.run(scenario())


def test_qr_login_sends_2fa_password_only_through_stdin(tmp_path: Path) -> None:
    async def scenario() -> None:
        qr = "\n".join(["▄▀" * 16 for _ in range(12)])
        stdout = ControlledStdout(
            [
                f"Scan QR\n{qr}\n\x1b[12A".encode("utf-8"),
                b"Enter 2FA Password:",
            ],
            [b"Login successfully!\n"],
        )
        login_process = FakeProcess(stdout=stdout)

        async def factory(_executable, *args, **_kwargs):
            if "login" in args:
                return login_process
            return FakeProcess(output=b"[]")

        bridge = make_bridge(tmp_path, factory)
        await bridge.start_qr_login()
        task = bridge.login_task
        await asyncio.sleep(0)

        assert bridge.auth_stage == "password"
        await bridge.submit_2fa_password("correct horse battery staple")
        assert login_process.stdin.writes == [b"correct horse battery staple\n"]
        assert "correct horse" not in bridge.as_public_state()["login_message"]

        stdout.release.set()
        assert task is not None
        await task
        assert bridge.authenticated is True

    asyncio.run(scenario())


def test_export_is_atomic_and_uses_selected_chat_id(tmp_path: Path) -> None:
    async def scenario() -> None:
        exported_arguments = []

        async def factory(_executable, *args, **_kwargs):
            exported_arguments.append(args)
            output_path = Path(args[args.index("--output") + 1])

            def write_export() -> None:
                output_path.write_text(
                    json.dumps({"id": 77, "messages": [{"id": 2}, {"id": 1}]}),
                    encoding="utf-8",
                )

            return FakeProcess(on_communicate=write_export)

        bridge = make_bridge(tmp_path, factory)
        bridge.authenticated = True
        bridge.auth_stage = "chats"
        bridge.chats["77"] = TdlChat(
            peer_id="77",
            title="Тест: чат",
            chat_type="group",
            username=None,
        )

        job = await bridge.start_export("77")
        task = bridge.export_task
        assert task is not None
        await task

        assert job.status == "completed"
        assert job.exported_messages == 2
        assert job.result_path is not None and job.result_path.exists()
        assert not list(job.output_directory.glob("*.part"))
        assert "--chat" in exported_arguments[0]
        assert exported_arguments[0][exported_arguments[0].index("--chat") + 1] == "77"
        assert "--all" in exported_arguments[0]
        assert "--with-content" in exported_arguments[0]

    asyncio.run(scenario())


def test_qr_and_dialog_parsers_handle_tdl_output() -> None:
    qr = "\n".join(["█" * 20 for _ in range(8)])
    assert _extract_latest_qr(f"status\n{qr}\nnext") == qr
    dialogs = _decode_dialogs('\x1b[32m[ {"id": 1, "type": "private"} ]\x1b[0m')
    assert dialogs == [{"id": 1, "type": "private"}]
