package com.example.asss4;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

public class Server {
    private String serverId;
    private SecretKey aesKey;      // Store the decrypted AES session key

    public Server(String serverId) {
        this.serverId = serverId;
    }

    // Register Server:
    public void registerWithKDC(KDC kdc) {
        try {
            kdc.registerServer(this);
        } catch (Exception e) {
            System.err.println("Server registration failed for ID: " + serverId);
            e.printStackTrace();
        }
    }

    // Getters for server ID and key pair
    public String getServerId() {
        return serverId;
    }


    // Decrypt session key and store it


    // Receive session key from client for verification
    public void receiveSessionKeyFromClient(byte[] encryptedKey, KDC kdc) {
        try {
            byte[] decryptedKey = kdc.decryptSessionKey(encryptedKey, serverId, false);

            if (decryptedKey != null) {

                aesKey = new SecretKeySpec(decryptedKey, "AES");
                System.out.println("Session key successfully decrypted and stored.");
                System.out.println(aesKey);
            } else {
                System.err.println("Error: Decrypted session key is null.");
            }
        } catch (Exception e) {
            System.err.println("Failed to decrypt session key: " + e.getMessage());
        }
    }

    // Receive and decrypt messages
    public String receiveMessage(byte[] encryptedMessage, SecretKey sessionKey) throws Exception {
        Cipher cipher = Cipher.getInstance("AES");
        cipher.init(Cipher.DECRYPT_MODE, sessionKey);
        byte[] decryptedBytes = cipher.doFinal(encryptedMessage);
        return new String(decryptedBytes);
    }

    public SecretKey getAesKey() {
        return aesKey;
    }
}