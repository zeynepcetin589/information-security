package com.example.asss4;

import javafx.scene.control.TextArea;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.io.BufferedReader;
import java.io.FileReader;
import java.io.FileWriter;
import java.io.IOException;
import java.security.*;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

public class KDC {
    private static Map<String, String> clientDatabase = new HashMap<>(); // Stores ClientID-ServerID and password
    private static Map<String, KeyPair> clientKeys = new HashMap<>();  // Stores ClientID and key pairs
    private Map<String, KeyPair> serverKeys = new HashMap<>(); // Stores ServerID and key pairs

    public KDC() {
        loadData(); // Load client data from the dataset at startup
        loadServerKeys(); // Load server key pairs

    }

    public void loadData() {
        try (BufferedReader reader = new BufferedReader(new FileReader("dataset.csv"))) {
            String line;
            while ((line = reader.readLine()) != null) {
                String[] parts = line.split(",");
                if (parts.length == 5) { // Includes serverId
                    String clientId = parts[0];
                    String serverId = parts[1];
                    String password = parts[2];
                    PublicKey publicKey = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(parts[3])));
                    PrivateKey privateKey = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(parts[4])));
                    KeyPair keyPair = new KeyPair(publicKey, privateKey);

                    clientDatabase.put(clientId + "-" + serverId, password);
                    clientKeys.put(clientId, keyPair);

                }
            }
            System.out.println("Data loaded from dataset.csv");
        } catch (Exception e) {
            System.err.println("Error loading data from dataset.csv: " + e.getMessage());
        }
    }

    public void loadServerKeys() {
        try (BufferedReader reader = new BufferedReader(new FileReader("server_dataset.csv"))) {
            String line;
            while ((line = reader.readLine()) != null) {
                String[] parts = line.split(",");
                if (parts.length == 3) {
                    String serverId = parts[0];
                    PublicKey publicKey = KeyFactory.getInstance("RSA")
                            .generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(parts[1])));
                    PrivateKey privateKey = KeyFactory.getInstance("RSA")
                            .generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(parts[2])));
                    KeyPair keyPair = new KeyPair(publicKey, privateKey);
                    serverKeys.put(serverId, keyPair);
                }
            }
            System.out.println("Server keys loaded from server_dataset.csv");
        } catch (Exception e) {
            System.err.println("Error loading server keys: " + e.getMessage());
        }
    }

    public KeyPair getClientKeysFromDataset(String clientId) {
        try (BufferedReader reader = new BufferedReader(new FileReader("dataset.csv"))) {
            String line;
            while ((line = reader.readLine()) != null) {
                String[] parts = line.split(",");
                if (parts.length == 5 && parts[0].equals(clientId)) {
                    PublicKey publicKey = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(parts[3])));
                    PrivateKey privateKey = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(parts[4])));
                    return new KeyPair(publicKey, privateKey);
                }
            }
        } catch (Exception e) {
            System.err.println("Error retrieving keys for client " + clientId + ": " + e.getMessage());
        }
        return null;
    }


    // Generate an RSA Key Pair
    public static KeyPair generateKeyPair() throws NoSuchAlgorithmException {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
        keyGen.initialize(2048);
        return keyGen.generateKeyPair();
    }

    // Register a client with the KDC
    public void registerClient(Client client, String serverId, TextArea logArea) {
        try {
            String key = client.getClientId() + "-" + serverId;

            // Check if client already exists
            if (clientDatabase.containsKey(key)) {
                String message = "Client with ID " + client.getClientId() + " is already registered with server " + serverId + ".";
                logArea.appendText(message + "\n"); // Log to the logArea
                Logger.log(message);
                return; // Do not proceed with registration
            }
            // Generate RSA key pair if the client is new
            KeyPair keyPair = generateKeyPair();

            clientKeys.put(client.getClientId(),keyPair);          // Store RSA key pair
            clientDatabase.put(key, client.getPassword()); // Store client credentials

            storeKeys(client.getClientId(), serverId, client.getPassword(), keyPair);                    // Save to file

            String successMessage = "Client " + client.getClientId() + " registered with server " + serverId + " successfully.";
            logArea.appendText(successMessage + "\n"); // Log to the logArea

            Logger.log("Client registered: ID=" + client.getClientId());
            Logger.log("Public Key: " +getClientKeysFromDataset(client.getClientId()).getPublic());
            Logger.log("Private Key: " + getClientKeysFromDataset(client.getClientId()).getPrivate());
        } catch (Exception e) {
            logArea.appendText("Client registration failed: " + e.getMessage() + "\n");
            Logger.log("Error during client registration: " + e.getMessage());
            e.printStackTrace();        }
    }


    public static void storeKeys(String id, String serverId, String password, KeyPair keyPair) {
        // Save client/server ID, public key, and private key
        try (FileWriter writer = new FileWriter("dataset.csv", true)) {
            PublicKey publicKey = keyPair.getPublic();
            PrivateKey privateKey = keyPair.getPrivate();
            writer.write(id + "," +
                    serverId + "," +
                    (password != null ? password : "") + "," +
                    Base64.getEncoder().encodeToString(publicKey.getEncoded()) + "," +
                    Base64.getEncoder().encodeToString(privateKey.getEncoded()) + "\n");
        } catch (IOException e) {
            System.err.println("Error saving keys for ID: " + id);
            throw new RuntimeException(e);
        }
    }

    public static void storeServerKeys(String serverId, KeyPair keyPair) {
        try (FileWriter writer = new FileWriter("server_dataset.csv", true)) {
            PublicKey publicKey = keyPair.getPublic();
            PrivateKey privateKey = keyPair.getPrivate();
            writer.write(serverId + "," +
                    Base64.getEncoder().encodeToString(publicKey.getEncoded()) + "," +
                    Base64.getEncoder().encodeToString(privateKey.getEncoded()) + "\n");
        } catch (IOException e) {
            System.err.println("Error saving server keys for ID: " + serverId);
            throw new RuntimeException(e);
        }
    }

    public Ticket[] authenticate(String clientID, String password, String serverID) throws Exception {

        // Validate client-server credentials
        if (!validateClient(clientID, serverID, password)) {
            throw new Exception("Authentication failed: Invalid client-server credentials for " + clientID + " and " + serverID);
        }

        // Generate AES session key
        SecretKey sessionKey = generateSessionKey(); // Valid AES key

        // Encrypt session key with client's public key
        PublicKey clientPublicKey = clientKeys.get(clientID).getPublic();
        byte[] encryptedSessionKeyForClient = encryptWithPublicKey(sessionKey.getEncoded(), clientPublicKey);

        // Encrypt session key with server's public key
        PublicKey serverPublicKey = serverKeys.get(serverID).getPublic();
        byte[] encryptedSessionKeyForServer = encryptWithPublicKey(sessionKey.getEncoded(), serverPublicKey);

        // Generate tickets using the encrypted session keys
        Ticket clientTicket = new Ticket(encryptedSessionKeyForClient, System.currentTimeMillis() + 300000);
        Ticket serverTicket = new Ticket(encryptedSessionKeyForServer, System.currentTimeMillis() + 300000);

        // Log the ticket issuance
        Logger.log("Ticket issued: Client=" + clientID + ", Server=" + serverID);
        return new Ticket[]{clientTicket, serverTicket};
    }


    // Generate AES session key
    public static SecretKey generateSessionKey() throws Exception {
        KeyGenerator keyGen = KeyGenerator.getInstance("AES");
        keyGen.init(256); // AES-128
        return keyGen.generateKey();
    }

    // Encrypt data with RSA public key
    public static byte[] encryptWithPublicKey(byte[] data, PublicKey publicKey) throws Exception {
        Cipher cipher = Cipher.getInstance("RSA");
        cipher.init(Cipher.ENCRYPT_MODE, publicKey);
        return cipher.doFinal(data);
    }

    // Decrypt data with RSA private key
    // KDC Class - Decrypt session keys for client and server
    public byte[] decryptSessionKey(byte[] encryptedKey, String id, boolean isClient) throws Exception {
        KeyPair keyPair;

        if (isClient) {
            keyPair = clientKeys.get(id);  // Get client's key pair
        } else {
            keyPair = serverKeys.get(id);  // Get server's key pair
        }

        if (keyPair == null) {
            throw new IllegalArgumentException("KeyPair not found for ID: " + id);
        }

        // Decrypt with private key
        Cipher cipher = Cipher.getInstance("RSA");
        cipher.init(Cipher.DECRYPT_MODE, keyPair.getPrivate());
        return cipher.doFinal(encryptedKey);
    }

    public boolean validateClient(String clientId, String serverId, String password) {
        String key = clientId + "-" + serverId;
        return clientDatabase.containsKey(key) && clientDatabase.get(key).equals(password);
    }

    public boolean validateServer(String serverId) {
        return serverKeys.containsKey(serverId);
    }

    public KeyPair getClientKeyPair(String clientId) {
        return clientKeys.get(clientId);
    }
    public KeyPair getServerKeyPair(String serverId) {
        return serverKeys.get(serverId);
    }
    public void registerServer(Server server) throws Exception {
        try {
            // Check if server already exists in memory
            if (serverKeys.containsKey(server.getServerId())) {
                String message = "Server with ID " + server.getServerId() + " is already registered.";
                Logger.log(message);
                return; // Do not proceed with registration
            }

            KeyPair keyPair = KDC.generateKeyPair(); // Generate RSA keys
            // Assign the key pair to the server

            serverKeys.put(server.getServerId(), keyPair);
            storeServerKeys(server.getServerId(), keyPair);

            String successMessage = "Server " + server.getServerId() + " registered successfully.";
            Logger.log(successMessage);
        } catch (Exception e) {
            Logger.log("Error during server registration: " + e.getMessage());
            e.printStackTrace();
        }
    }
}