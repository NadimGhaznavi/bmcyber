# UC-ZMQ · Obtain a bounded reply

[Project scenarios](../README.md) · [bmforge-zmq](../../../.agents/skills/bmforge-zmq/references/specification.md) `__SPEC_VERSION__` · [Pin](../../../.agents/bmforge/lock.json)

**Starter · unverified.** Confirm the project goal and record the decision before treating it as approved.

## Use case

A client requests an operation and receives one result or a bounded failure. If a reply is lost the outcome may be unknown.

[Analysis](#analysis) · [Design](#design) · [Artifacts](#artifacts) · [Acceptance](#acceptance)

## Analysis

The caller identifies a supported operation. The receiver validates the request, delegates it and communicates the outcome.

## Design

Use the agreed ZeroMQ REQ/REP endpoint and message catalogue. Keep socket ownership and timeouts in the transport.

**Pinned references only** — [`ZMQServer.py`](../../../.agents/skills/bmforge-zmq/references/source/bmgeoip/bmgeoip/zmq/ZMQServer.py) · [`ZMQMsg.py`](../../../.agents/skills/bmforge-zmq/references/source/bmgeoip/bmgeoip/zmq/ZMQMsg.py)

## Acceptance

Send a valid request, a malformed envelope and another valid request. Check the timeout with an unavailable listener.

**Evidence** — Not run. Link tests and record the revision and observed results.

## Artifacts

Link endpoint configuration, dispatch, request handling and transport tests.
