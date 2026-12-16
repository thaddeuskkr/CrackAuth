package dev.tkkr.crackauth.velocity;

import dev.tkkr.crackauth.common.BackendProtocol;

/** One backend connection. HELLO and ServerPostConnect can arrive in either order. */
final class BackendLink {
    enum State { WAITING, READY, SENT, ACKNOWLEDGED, INCOMPATIBLE, UNCONFIGURED, MISSING, FAILED }

    private boolean connected;
    private BackendProtocol.Hello hello;
    private State state = State.WAITING;
    private byte[] frame;

    synchronized void connected() {
        connected = true;
    }

    synchronized boolean hello(BackendProtocol.Hello message) {
        if (state != State.WAITING) {
            return false;
        }
        hello = message;
        state = !message.compatible() ? State.INCOMPATIBLE
                : !message.configured() ? State.UNCONFIGURED : State.READY;
        return true;
    }

    synchronized boolean begin(byte[] data) {
        if (!connected || state != State.READY) {
            return false;
        }
        frame = data;
        state = State.SENT;
        return true;
    }

    synchronized boolean acknowledge(byte[] data) {
        if (state != State.SENT || !hello.accepts(data, frame)) {
            return false;
        }
        state = State.ACKNOWLEDGED;
        frame = null;
        return true;
    }

    synchronized boolean timeout(State expected) {
        if (state != expected) {
            return false;
        }
        state = expected == State.WAITING ? State.MISSING : State.FAILED;
        frame = null;
        return true;
    }

    synchronized State state() {
        return state;
    }

    synchronized BackendProtocol.Hello hello() {
        return hello;
    }
}
