"""Transport integration boundaries for independently operated participants.

Bind the existing application's transport functions once per participant.
No transport protocol, private key exchange or automatic retry is introduced.
"""
from types import MappingProxyType

from .sender_adapter import observe_dispatch
from .receiver_adapter import observe_arrival
from .validation import _validators


def _context(plan, sent, artifact_id):
    validators = _validators()
    if not validators["run_plan"].is_valid(plan) or not validators["event"].is_valid(sent):
        raise ValueError("Invalid transfer context")
    artifacts = [a for a in sent["artifacts"] if a["artifact_id"] == artifact_id]
    if len(artifacts) != 1:
        raise ValueError("No unique artifact")
    context = {k: sent[k] for k in (
        "run_id", "handoff_id", "contract_id", "contract_version",
        "from_step", "to_step")}
    context.update(sent_event_id=sent["event_id"], artifact_id=artifact_id,
                   artifact_version_id=artifacts[0]["artifact_version_id"],
                   attempt_number=sent.get("attempt_number", 1),
                   retry_of_handoff_id=sent.get("retry_of_handoff_id"))
    return MappingProxyType(context)


class ObservedSender:
    """Wrap a real send operation accepting (bytes, immutable context)."""

    def __init__(self, *, send, sender_id, key_id, private_key):
        if not callable(send):
            raise TypeError("Send operation must be callable")
        self._send = send
        self._identity = dict(sender_id=sender_id, key_id=key_id,
                              private_key=private_key)

    def send(self, *, plan, sent, artifact_id, file_path):
        context = _context(plan, sent, artifact_id)

        def dispatch(data, destination):
            if destination != context["to_step"]:
                raise ValueError("Destination mismatch")
            return self._send(data, context)

        return observe_dispatch(plan=plan, sent=sent, artifact_id=artifact_id,
                                file_path=file_path, dispatch=dispatch,
                                **self._identity)


class ObservedReceiver:
    """Wrap a real receive operation accepting immutable transfer context."""

    def __init__(self, *, receive, receiver_id, key_id, private_key):
        if not callable(receive):
            raise TypeError("Receive operation must be callable")
        self._receive = receive
        self._identity = dict(receiver_id=receiver_id, key_id=key_id,
                              private_key=private_key)

    def receive(self, *, plan, sent, artifact_id):
        context = _context(plan, sent, artifact_id)
        data = None

        def receive(handoff_id, aid):
            nonlocal data
            if (handoff_id, aid) != (context["handoff_id"], context["artifact_id"]):
                raise ValueError("Transfer context mismatch")
            data = self._receive(context)
            return data

        report = observe_arrival(plan=plan, sent=sent, artifact_id=artifact_id,
                                 receive=receive, **self._identity)
        return data, report
