package com.example.asss4;

public class Ticket {
    private byte[] sessionKey;
    private long expirationTime;

    public Ticket(byte[] sessionKey,  long expirationTime) {
        this.sessionKey= sessionKey;
        this.expirationTime = expirationTime;
    }

    public boolean isExpired() {
        return System.currentTimeMillis() > expirationTime;
    }

    // Getters

    public byte[] getSessionKey() {
        if (isExpired()) {
            throw new IllegalStateException("Ticket has expired. Please re-authenticate.");
        }
        return sessionKey;
    }

    public long getExpirationTime() {
        return expirationTime;
    }
}