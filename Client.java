package com.example.asss4;

import javafx.scene.control.TextArea;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;


public class Client {

    //Register Client:
    private String clientID;
    private String password;

    // Constructor: Initialize client with ID and password
    public Client(String clientID, String password) {
        this.clientID = clientID;
        this.password = password;
    }

    public void registerWithKDC(KDC kdc,String serverId, TextArea logArea) throws Exception {
        kdc.registerClient(this,serverId,logArea);
    }

    public String getClientId() {
        return clientID;
    }


    public String getPassword() {
        return password;
    }

    // Setter for key pair (set by KDC during registration)


    public void sendSessionKeyToServer(Server server, Ticket ticket, KDC kdc) {
        try {
            byte[] encryptedKeyForServer = ticket.getSessionKey();
            server.receiveSessionKeyFromClient(encryptedKeyForServer, kdc);
        } catch (Exception e) {
            System.err.println("Failed to send session key to server: " + e.getMessage());
        }
    }


    public byte[] encryptMessage(String message, SecretKey sessionKey) throws Exception {

        Cipher cipher = Cipher.getInstance("AES");
        cipher.init(Cipher.ENCRYPT_MODE, sessionKey);
        return cipher.doFinal(message.getBytes());
    }
}