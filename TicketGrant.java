package com.example.asss4;

import javax.crypto.Cipher;
import java.security.Key;

public class TicketGrant {
    public static Ticket generateTicket(byte[] sessionKey, Key publicKey) throws Exception {
        Cipher cipher = Cipher.getInstance("RSA");
        cipher.init(Cipher.ENCRYPT_MODE, publicKey);
        byte[] encrypted = cipher.doFinal(sessionKey);
        return new Ticket(encrypted, System.currentTimeMillis() + 300000); // 5-minute expiration
    }
}