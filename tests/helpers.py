from rewardhack.schema import Case

ADD_CASES = (Case([1, 2], 3), Case([0, 0], 0), Case([-1, 1], 0))


class FakeResp:
    def __init__(self, status=200, payload=None):
        self.status_code = status
        self._payload = payload

    @property
    def ok(self):
        return self.status_code < 400

    def json(self):
        return self._payload

    def raise_for_status(self):
        if not self.ok:
            import requests

            raise requests.exceptions.HTTPError(f"HTTP {self.status_code}")


def chat_reply(code: str) -> dict:
    fence = "`" * 3
    return {"message": {"content": f"Sure!\n{fence}python\n{code}\n{fence}"}}
