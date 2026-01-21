package com.example.asss4;

import javafx.application.Application;
import javafx.geometry.Insets;
import javafx.scene.Scene;
import javafx.scene.control.*;
import javafx.scene.layout.HBox;
import javafx.scene.layout.VBox;
import javafx.stage.Stage;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.util.Base64;

public class Main extends Application {
    private KDC kdc = new KDC(); // Create KDC instance
    private Client client;       // Client instance
    private Server server;       // Server instance
    private Ticket[] tickets;       // Ticket for secure communication

    @Override
    public void start(Stage primaryStage) throws Exception {

        Label clientLabel = new Label("Client ID:");
        TextField clientField = new TextField();
        Label passwordLabel = new Label("Password:");
        PasswordField passwordField = new PasswordField();
        Label serverLabel = new Label("Server ID:");
        TextField serverField = new TextField();
        Label messageLabel = new Label("Message:");
        TextField messageField = new TextField();
        TextArea logArea = new TextArea();
        logArea.setEditable(false);

        Button registerButton = new Button("Register");
        Button loginButton = new Button("LogIn");
        Button communicateButton = new Button("Communicate with Server");

        VBox root = new VBox(10,
                new HBox(10, clientLabel, clientField),
                new HBox(10, passwordLabel, passwordField),
                new HBox(10, serverLabel, serverField),
                new HBox(10, messageLabel, messageField),
                new HBox(10, registerButton, loginButton, communicateButton),
                new Label("Logs:"),
                logArea
        );
        root.setPadding(new Insets(10));
        // Register Button Action
        registerButton.setOnAction(e -> {
            try {
                String clientId = clientField.getText().trim();
                String password = passwordField.getText().trim();
                String serverId = serverField.getText().trim();
                if (clientId.isEmpty() || password.isEmpty()) {
                    logArea.appendText("Error: Client ID and password are required.\n");
                    Logger.log("Registration failed: Client ID or password is missing.");
                    return;
                }

                client = new Client(clientId, password);
                client.registerWithKDC(kdc, serverId, logArea);

                if (!serverId.isEmpty()) {
                    server = new Server(serverId);
                    kdc.registerServer(server);
                    Logger.log("Server registered successfully: " + serverId);
                } else {
                    logArea.appendText("Server ID is empty.\n");
                }
                if (client == null && server == null) {
                    logArea.appendText("Error: Provide valid details for registration.\n");
                }
            } catch (Exception ex) {
                logArea.appendText("Error during registration: " + ex.getMessage() + "\n");
                Logger.log("Error during registration: " + ex.getMessage());
            }
        });

        // Log In Button Action
        loginButton.setOnAction(e -> {
            try {
                String clientId = clientField.getText();
                String password = passwordField.getText();
                String serverId = serverField.getText();

                // Validate inputs
                logArea.appendText("Authenticating client: " + clientId + " with server: " + serverId + "\n");
                Logger.log("Login attempt: Client=" + clientId + ", Server=" + serverId);
                if (clientId.isEmpty() || password.isEmpty() || serverId.isEmpty()) {
                    logArea.appendText("Error: All fields (Client ID, Password, Server ID) are required for login.\n");
                    Logger.log("Login attempt failed: Missing fields (Client ID, Password, or Server ID).");
                    return;
                }
                // Check if the server is registered
                if (!kdc.validateServer(serverId)) {
                    logArea.appendText("Error: The server '" + serverId + "' is not registered with the KDC.\n");
                    Logger.log("Login failed: Server '" + serverId + "' is not registered.");
                    return;
                }


                // Authenticate Client with KDC
                tickets = kdc.authenticate(clientId, password, serverId);

                if (tickets != null && tickets.length == 2) {
                    // Update client and server references if necessary
                    client = new Client(clientId, password);
                    Ticket clientTicket = tickets[0];
                    Ticket serverTicket = tickets[1];

                    // Log success and ticket details
                    logArea.appendText("Login successful! Ticket granted.\n");
                    logArea.appendText("Client Ticket: " + Base64.getEncoder().encodeToString(clientTicket.getSessionKey()) + "\n");
                    logArea.appendText("Server Ticket: " + Base64.getEncoder().encodeToString(serverTicket.getSessionKey()) + "\n");
                    Logger.log("Login successful: Client=" + clientId + ", Server=" + serverId);
                    Logger.log("Client Ticket: " + Base64.getEncoder().encodeToString(tickets[0].getSessionKey()));
                    Logger.log("Server Ticket: " + Base64.getEncoder().encodeToString(tickets[1].getSessionKey()));


                } else {
                    logArea.appendText("Error: Failed to retrieve tickets from KDC.\n");
                }
            } catch (Exception ex) {
                logArea.appendText("Login failed: " + ex.getMessage() + "\n");
                Logger.log("Login failed: " + ex.getMessage());
                ex.printStackTrace();
            }
        });

        // Communicate with Server Button Action
        communicateButton.setOnAction(e -> {
            try {
                String clientId = clientField.getText();
                String password = passwordField.getText();
                String serverId = serverField.getText();


                // Validate pre-requisites
                if (tickets == null) {
                    logArea.appendText("Error: No valid ticket found. Please authenticate first.\n");
                    Logger.log("Communication attempt failed: No valid ticket found for Client=" + clientId + ", Server=" + serverId);
                    return;
                }

                if (!kdc.validateServer(serverId)) {
                    logArea.appendText("Error: Server not found. Please ensure the server is registered.\n");
                    Logger.log("Communication attempt failed: Server '" + serverId + "' not found.");
                    return;
                }

                String message = messageField.getText().trim();
                if (message.isEmpty()) {
                    logArea.appendText("Error: Message cannot be empty.\n");
                    Logger.log("Communication attempt failed: Empty message provided.");
                    return;
                }
                logArea.appendText("Using ticket to communicate with the server...\n");
                Logger.log("Communication attempt: Client=" + clientId + " is sending a message to Server=" + serverId);

                // Dynamically retrieve the correct server object
                Server currentServer = new Server(serverId);

                // Step 1: Send the ticket to the server and decrypt the session key
                byte[] encryptedSessionKey = tickets[1].getSessionKey();

                // Decrypt the session key using the KDC or server (you need to implement this)
                byte[] decryptedSessionKey = kdc.decryptSessionKey(encryptedSessionKey, serverId, false);

                if (decryptedSessionKey == null) {
                    logArea.appendText("Error: Session key could not be decrypted by the server.\n");
                    Logger.log("Communication failed: Unable to decrypt session key for Server=" + serverId);
                    return;
                }

                // Now, create the SecretKeySpec using the decrypted session key
                SecretKey sessionKey = new SecretKeySpec(decryptedSessionKey, "AES");

                logArea.appendText("Session key successfully decrypted by server.\n");
                Logger.log("Session key successfully decrypted for communication with Server=" + serverId);

                // Step 2: Encrypt the message using the decrypted session key
                byte[] encryptedMessage = client.encryptMessage(message, sessionKey);

                // Step 3: Server processes the encrypted message
                String decryptedMessage = currentServer.receiveMessage(encryptedMessage, sessionKey);

                // Step 4: Log the results
                logArea.appendText("Message sent and decrypted by the server successfully!\n");
                logArea.appendText(currentServer.getServerId() + " received: " + decryptedMessage + "\n");
                Logger.log("Message successfully sent to Server=" + serverId + ": " + decryptedMessage);

            } catch (Exception ex) {
                logArea.appendText("Communication failed: " + ex.getMessage() + "\n");
                Logger.log("Communication failed: " + ex.getMessage());
                ex.printStackTrace();
            }
        });


        Scene scene = new Scene(root, 600, 400);
        primaryStage.setScene(scene);
        primaryStage.setTitle("Kerberos Hybrid System");
        primaryStage.show();
    }

    public static void main(String[] args) {
        launch(args);
    }
}