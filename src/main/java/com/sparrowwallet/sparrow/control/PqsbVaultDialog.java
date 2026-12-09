package com.sparrowwallet.sparrow.control;

import com.google.common.base.Throwables;
import com.sparrowwallet.drongo.KeyPurpose;
import com.sparrowwallet.drongo.Network;
import com.sparrowwallet.drongo.SecureString;
import com.sparrowwallet.drongo.Utils;
import com.sparrowwallet.drongo.address.Address;
import com.sparrowwallet.drongo.address.InvalidAddressException;
import com.sparrowwallet.drongo.policy.PolicyType;
import com.sparrowwallet.drongo.pqsb.*;
import com.sparrowwallet.drongo.protocol.*;
import com.sparrowwallet.drongo.wallet.Wallet;
import com.sparrowwallet.sparrow.AppServices;
import com.sparrowwallet.sparrow.glyphfont.FontAwesome5;
import com.sparrowwallet.sparrow.io.Config;
import com.sparrowwallet.sparrow.io.PqsbVaultFile;
import com.sparrowwallet.sparrow.net.ElectrumServer;
import com.sparrowwallet.sparrow.net.ServerType;
import javafx.application.Platform;
import javafx.collections.FXCollections;
import javafx.concurrent.Service;
import javafx.concurrent.Task;
import javafx.event.ActionEvent;
import javafx.geometry.Insets;
import javafx.scene.control.*;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.stage.FileChooser;
import javafx.stage.Stage;
import javafx.util.StringConverter;
import org.controlsfx.glyphfont.Glyph;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import tornadofx.control.Field;
import tornadofx.control.Fieldset;
import tornadofx.control.Form;

import java.io.File;
import java.nio.file.Path;
import java.util.*;
import java.util.stream.Collectors;

/**
 * Dialog for creating, funding, spending, and verifying Espresso Post-Quantum SegWit (PQSB) P2WSH vaults.
 *
 * Enforces single-use vault safety: each vault is saved atomically before its deposit address is shown,
 * and once signed, {@code spent_by} and {@code spend_hex} are persisted before opening the finalized
 * transaction in Sparrow's Transaction Editor for inspection and broadcast.
 */
public class PqsbVaultDialog extends Dialog<Transaction> {
    private static final Logger log = LoggerFactory.getLogger(PqsbVaultDialog.class);

    // Create tab controls
    private final ComboBox<PqsbLevel> createLevelCombo;
    private final CheckBox encryptVaultCheck;
    private final CopyableLabel createAddressLabel;
    private final CopyableLabel createScriptHashLabel;
    private final Label createInfoLabel;
    private final Button showCreateQrButton;
    private PqsbLock createdLock;

    // Spend tab controls
    private final TextField vaultPathField;
    private final CopyableLabel spendVariantLabel;
    private final CopyableLabel spendAddressLabel;
    private final CopyableLabel spendStatusLabel;
    private final Button openSavedSpendButton;
    private final Button fetchUtxosButton;
    private final ComboBox<TransactionOutput> utxoCombo;
    private final TextField manualOutpointField;
    private final TextField manualAmountField;
    private final ComboBoxTextField toAddressField;
    private final FeeRangeSlider feeRange;
    private final CopyableLabel feeSummaryLabel;
    private final TextField externalSolverField;
    private final Button signSpendButton;

    private Path loadedVaultPath;
    private PqsbLock loadedLock;
    private SecureString loadedPassphrase;

    // Verify tab controls
    private final TextArea verifySpendHexArea;
    private final TextArea verifyFundingHexArea;
    private final TextField verifyAmountField;
    private final TextArea verifyOutputArea;

    public PqsbVaultDialog(Wallet activeWallet) {
        final DialogPane dialogPane = getDialogPane();
        dialogPane.getStylesheets().add(AppServices.class.getResource("general.css").toExternalForm());
        dialogPane.getStylesheets().add(AppServices.class.getResource("dialog.css").toExternalForm());
        AppServices.setStageIcon(dialogPane.getScene().getWindow());

        setTitle("Espresso Post-Quantum SegWit Vault (PQSB)");
        dialogPane.setHeaderText("Espresso PQSB-SegWit One-Time P2WSH Vault");
        Glyph shield = new Glyph(FontAwesome5.FONT_NAME, FontAwesome5.Glyph.LOCK);
        shield.setFontSize(40);
        dialogPane.setGraphic(new DecorativePane(shield));

        TabPane tabPane = new TabPane();
        tabPane.setTabClosingPolicy(TabPane.TabClosingPolicy.UNAVAILABLE);

        // ---- Tab 1: Create Vault ----
        Form createForm = new Form();
        Fieldset createFieldset = new Fieldset();
        createFieldset.setText("");
        createFieldset.setSpacing(10);

        Field levelField = new Field();
        levelField.setText("Security Level:");
        createLevelCombo = new ComboBox<>(FXCollections.observableArrayList(PqsbLevel.values()));
        createLevelCombo.setValue(PqsbLevel.DEFAULT);
        createLevelCombo.setMaxWidth(Double.MAX_VALUE);
        HBox.setHgrow(createLevelCombo, Priority.ALWAYS);
        levelField.getInputs().add(createLevelCombo);

        Field formatField = new Field();
        formatField.setText("Vault Encryption:");
        encryptVaultCheck = new CheckBox("Encrypt with Argon2id + AES-256-GCM (.pqsb); uncheck for plain Espresso lock.json");
        encryptVaultCheck.setSelected(true);
        formatField.getInputs().add(encryptVaultCheck);

        Field generateField = new Field();
        generateField.setText("");
        Button generateSaveButton = new Button("Generate & Save New Vault...");
        generateSaveButton.setGraphic(getGlyph(FontAwesome5.Glyph.KEY));
        generateSaveButton.setOnAction(e -> generateAndSaveVault());
        generateField.getInputs().add(generateSaveButton);

        Field createAddrField = new Field();
        createAddrField.setText("Deposit Address:");
        createAddressLabel = new CopyableLabel("Generate and save a vault first");
        createAddressLabel.getStyleClass().add("fixed-width");
        showCreateQrButton = new Button("", getGlyph(FontAwesome5.Glyph.QRCODE));
        showCreateQrButton.setDisable(true);
        showCreateQrButton.setOnAction(e -> showAddressQr(createAddressLabel.getText()));
        HBox addrBox = new HBox(8, createAddressLabel, showCreateQrButton);
        HBox.setHgrow(createAddressLabel, Priority.ALWAYS);
        createAddrField.getInputs().add(addrBox);

        Field scriptHashField = new Field();
        scriptHashField.setText("Witness Script SHA256:");
        createScriptHashLabel = new CopyableLabel("");
        createScriptHashLabel.getStyleClass().add("fixed-width");
        scriptHashField.getInputs().add(createScriptHashLabel);

        Field infoField = new Field();
        infoField.setText("Vault Details:");
        createInfoLabel = new Label("One-time P2WSH lock. Fund once and spend once; never reuse or RBF-replace a PQSB vault.");
        createInfoLabel.setWrapText(true);
        infoField.getInputs().add(createInfoLabel);

        createFieldset.getChildren().addAll(levelField, formatField, generateField, createAddrField, scriptHashField, infoField);
        createForm.getChildren().add(createFieldset);
        Tab createTab = new Tab("Create Vault", createForm);

        // ---- Tab 2: Load & Spend Vault ----
        Form spendForm = new Form();
        Fieldset spendFieldset = new Fieldset();
        spendFieldset.setText("");
        spendFieldset.setSpacing(8);

        Field vaultFileField = new Field();
        vaultFileField.setText("Vault File:");
        vaultPathField = new TextField();
        vaultPathField.setEditable(false);
        vaultPathField.setPromptText("Open a .pqsb encrypted vault or Espresso lock.json");
        HBox.setHgrow(vaultPathField, Priority.ALWAYS);
        Button browseVaultBtn = new Button("Open...", getGlyph(FontAwesome5.Glyph.FILE_IMPORT));
        browseVaultBtn.setOnAction(e -> openVaultFile());
        vaultFileField.getInputs().add(new HBox(6, vaultPathField, browseVaultBtn));

        Field variantField = new Field();
        variantField.setText("Vault Type:");
        spendVariantLabel = new CopyableLabel("");
        variantField.getInputs().add(spendVariantLabel);

        Field spendAddrField = new Field();
        spendAddrField.setText("Vault Address:");
        spendAddressLabel = new CopyableLabel("");
        spendAddressLabel.getStyleClass().add("fixed-width");
        spendAddrField.getInputs().add(spendAddressLabel);

        Field statusField = new Field();
        statusField.setText("Status:");
        spendStatusLabel = new CopyableLabel("");
        openSavedSpendButton = new Button("Open Saved Spend Tx");
        openSavedSpendButton.setVisible(false);
        openSavedSpendButton.setManaged(false);
        openSavedSpendButton.setOnAction(e -> openSavedSpendTransaction());
        statusField.getInputs().add(new HBox(8, spendStatusLabel, openSavedSpendButton));

        Field utxoField = new Field();
        utxoField.setText("Funding UTXO:");
        utxoCombo = new ComboBox<>();
        utxoCombo.setMaxWidth(Double.MAX_VALUE);
        HBox.setHgrow(utxoCombo, Priority.ALWAYS);
        utxoCombo.setConverter(new StringConverter<>() {
            @Override
            public String toString(TransactionOutput out) {
                if(out == null) return "";
                return out.getHash() + ":" + out.getIndex() + " (" + out.getValue() + " sats)";
            }

            @Override
            public TransactionOutput fromString(String s) {
                return null;
            }
        });
        fetchUtxosButton = new Button("Fetch UTXOs", getGlyph(FontAwesome5.Glyph.SEARCH));
        fetchUtxosButton.setDisable(true);
        fetchUtxosButton.setOnAction(e -> fetchVaultUtxos());
        utxoField.getInputs().add(new HBox(6, utxoCombo, fetchUtxosButton));

        Field manualField = new Field();
        manualField.setText("Outpoint / Sats:");
        manualOutpointField = new TextField();
        manualOutpointField.setPromptText("txid:vout (offline/manual)");
        manualOutpointField.getStyleClass().add("fixed-width");
        HBox.setHgrow(manualOutpointField, Priority.ALWAYS);
        manualAmountField = new TextField();
        manualAmountField.setPromptText("Amount (sats)");
        manualAmountField.setPrefWidth(130);
        manualOutpointField.textProperty().addListener((obs, o, n) -> updateSpendControls());
        manualAmountField.textProperty().addListener((obs, o, n) -> updateSpendControls());
        utxoCombo.valueProperty().addListener((obs, o, selected) -> {
            if(selected != null) {
                manualOutpointField.setText(selected.getHash().toString() + ":" + selected.getIndex());
                manualAmountField.setText(Long.toString(selected.getValue()));
            }
            updateSpendControls();
        });
        manualField.getInputs().add(new HBox(6, manualOutpointField, manualAmountField));

        Field toField = new Field();
        toField.setText("Spend To:");
        toAddressField = new ComboBoxTextField();
        toAddressField.getStyleClass().add("fixed-width");
        toAddressField.setSkin(new AddressTextFieldSkin(toAddressField));
        ComboBox<Wallet> toWallet = new ComboBox<>();
        toWallet.setItems(FXCollections.observableList(AppServices.get().getOpenWallets().keySet().stream()
                .filter(w -> !w.isWhirlpoolChildWallet() && !w.isBip47() && w.getPolicyType() != PolicyType.SINGLE_SP)
                .collect(Collectors.toList())));
        toAddressField.setComboProperty(toWallet);
        toWallet.prefWidthProperty().bind(toAddressField.widthProperty());
        toAddressField.<Wallet>setOnChoose(w -> {
            if(w != null) {
                toAddressField.setText(w.getFreshNode(KeyPurpose.RECEIVE).getAddress().toString());
            }
        });
        toAddressField.textProperty().addListener((obs, o, n) -> updateSpendControls());
        StackPane toStack = new StackPane(toWallet, toAddressField);
        HBox.setHgrow(toStack, Priority.ALWAYS);
        toField.getInputs().add(toStack);

        Field feeRangeField = new Field();
        feeRangeField.setText("Fee Range:");
        feeRange = new FeeRangeSlider();
        feeRange.setMaxWidth(320);
        feeRange.setFeeRate(AppServices.getDefaultFeeRate());
        feeRange.valueProperty().addListener((obs, o, n) -> updateSpendControls());
        feeRangeField.getInputs().add(feeRange);

        Field feeSummaryField = new Field();
        feeSummaryField.setText("Estimated Fee:");
        feeSummaryLabel = new CopyableLabel("");
        feeSummaryField.getInputs().add(feeSummaryLabel);

        Field solverField = new Field();
        solverField.setText("External Solver:");
        externalSolverField = new TextField();
        externalSolverField.setPromptText("Optional: path to Espresso native/GPU solver (blank = built-in Java solver)");
        HBox.setHgrow(externalSolverField, Priority.ALWAYS);
        Button browseSolverBtn = new Button("Browse...");
        browseSolverBtn.setOnAction(e -> browseExternalSolver());
        solverField.getInputs().add(new HBox(6, externalSolverField, browseSolverBtn));

        Field signActionField = new Field();
        signActionField.setText("");
        signSpendButton = new Button("Sign PQSB Spend Transaction", getGlyph(FontAwesome5.Glyph.PEN_FANCY));
        signSpendButton.setDisable(true);
        signSpendButton.setOnAction(e -> signSpendTransaction());
        signActionField.getInputs().add(signSpendButton);

        spendFieldset.getChildren().addAll(
                vaultFileField, variantField, spendAddrField, statusField,
                utxoField, manualField, toField, feeRangeField, feeSummaryField, solverField, signActionField
        );
        spendForm.getChildren().add(spendFieldset);
        Tab spendTab = new Tab("Spend Vault", spendForm);

        // ---- Tab 3: Verify Spend ----
        VBox verifyBox = new VBox(8);
        verifyBox.setPadding(new Insets(12));
        verifySpendHexArea = new TextArea();
        verifySpendHexArea.setPromptText("Paste raw PQSB-SegWit spend transaction hex");
        verifySpendHexArea.setWrapText(true);
        verifySpendHexArea.setPrefRowCount(3);
        verifySpendHexArea.getStyleClass().add("fixed-width");

        verifyFundingHexArea = new TextArea();
        verifyFundingHexArea.setPromptText("Optional: paste raw funding transaction hex (extracts exact prevout amount & checks P2WSH scriptPubKey)");
        verifyFundingHexArea.setWrapText(true);
        verifyFundingHexArea.setPrefRowCount(2);
        verifyFundingHexArea.getStyleClass().add("fixed-width");

        verifyAmountField = new TextField();
        verifyAmountField.setPromptText("Input amount in satoshis (used if funding tx hex is empty)");

        Button verifyButton = new Button("Verify PQSB-SegWit Spend", getGlyph(FontAwesome5.Glyph.CHECK_CIRCLE));
        verifyButton.setOnAction(e -> runVerification());

        verifyOutputArea = new TextArea();
        verifyOutputArea.setEditable(false);
        verifyOutputArea.setWrapText(true);
        verifyOutputArea.setPrefRowCount(6);
        verifyOutputArea.getStyleClass().add("fixed-width");

        verifyBox.getChildren().addAll(
                new Label("Spend Transaction Hex:"), verifySpendHexArea,
                new Label("Funding Transaction Hex (optional):"), verifyFundingHexArea,
                new Label("Or Spent Input Amount (sats):"), verifyAmountField,
                verifyButton,
                new Label("Verification Report:"), verifyOutputArea
        );
        Tab verifyTab = new Tab("Verify Spend", verifyBox);

        tabPane.getTabs().addAll(createTab, spendTab, verifyTab);
        dialogPane.setContent(tabPane);

        if(activeWallet != null && activeWallet.getPolicyType() != PolicyType.SINGLE_SP) {
            toAddressField.setText(activeWallet.getFreshNode(KeyPurpose.RECEIVE).getAddress().toString());
        }

        ButtonType closeButtonType = new ButtonType("Close", ButtonBar.ButtonData.CANCEL_CLOSE);
        dialogPane.getButtonTypes().add(closeButtonType);
        setResultConverter(btn -> null);

        dialogPane.setPrefWidth(740);
        AppServices.onEscapePressed(dialogPane.getScene(), () -> setResult(null));
        AppServices.moveToActiveWindowScreen(this);

        setOnCloseRequest(e -> clearLoadedSecrets());
        setOnHidden(e -> clearLoadedSecrets());
    }

    private void generateAndSaveVault() {
        PqsbLevel level = createLevelCombo.getValue();
        if(level == null) {
            return;
        }
        Network network = Network.get();
        boolean encrypt = encryptVaultCheck.isSelected();

        SecureString passphrase = null;
        if(encrypt) {
            WalletPasswordDialog pwdDialog = new WalletPasswordDialog("New PQSB Vault", WalletPasswordDialog.PasswordRequirement.UPDATE_NEW);
            pwdDialog.initOwner(getDialogPane().getScene().getWindow());
            Optional<SecureString> optPwd = pwdDialog.showAndWait();
            if(optPwd.isEmpty()) {
                return;
            }
            passphrase = optPwd.get();
            if(passphrase.length() == 0) {
                passphrase.clear();
                passphrase = null;
                encrypt = false;
            }
        }

        FileChooser chooser = new FileChooser();
        chooser.setTitle("Save Espresso PQSB Vault");
        if(encrypt) {
            chooser.setInitialFileName("pqsb-L" + level.getBits() + ".pqsb");
            chooser.getExtensionFilters().add(new FileChooser.ExtensionFilter("Encrypted Sparrow PQSB Vault (*.pqsb)", "*.pqsb"));
        } else {
            chooser.setInitialFileName("pqsb-L" + level.getBits() + "-lock.json");
            chooser.getExtensionFilters().add(new FileChooser.ExtensionFilter("Espresso PQSB Lock JSON (*.json)", "*.json"));
        }

        Stage stage = new Stage();
        AppServices.moveToActiveWindowScreen(stage, 800, 450);
        File file = chooser.showSaveDialog(stage);
        if(file == null) {
            if(passphrase != null) passphrase.clear();
            return;
        }

        try {
            PqsbLock lock = PqsbLock.generate(level);
            lock.setNetworkName(PqsbLock.toEspressoNetworkName(network));
            PqsbVaultFile.save(file.toPath(), lock, network, passphrase);

            if(createdLock != null) {
                createdLock.clearSecrets();
            }
            createdLock = lock;

            String addr = lock.getAddressString(network);
            createAddressLabel.setText(addr);
            createScriptHashLabel.setText(Sha256Hash.of(lock.getWitnessScriptBytes()).toString());
            createInfoLabel.setText(String.format(
                    "Saved %s (%d-bit, %d commitments, %d gates, %d B witnessScript, <= %d vB spend). Fund this address ONCE.",
                    encrypt ? "encrypted .pqsb vault" : "plain Espresso lock.json",
                    level.getBits(), level.getCommitments(), level.getPositions(),
                    lock.getWitnessScriptBytes().length, level.getMaxVsizeP2wpkh()));
            showCreateQrButton.setDisable(false);
        } catch(Exception ex) {
            log.error("Failed to generate and save PQSB vault", ex);
            AppServices.showErrorDialog("Failed to Create Vault", ex.getMessage());
        } finally {
            if(passphrase != null) {
                passphrase.clear();
            }
        }
    }

    private void openVaultFile() {
        FileChooser chooser = new FileChooser();
        chooser.setTitle("Open Espresso PQSB Vault");
        chooser.getExtensionFilters().addAll(
                new FileChooser.ExtensionFilter("PQSB Vaults (*.pqsb, *.json)", "*.pqsb", "*.json"),
                new FileChooser.ExtensionFilter("All Files", "*.*")
        );
        Stage stage = new Stage();
        AppServices.moveToActiveWindowScreen(stage, 800, 450);
        File file = chooser.showOpenDialog(stage);
        if(file == null) {
            return;
        }

        try {
            Path path = file.toPath();
            SecureString pwd = null;
            if(PqsbVaultFile.isEncrypted(path)) {
                WalletPasswordDialog pwdDialog = new WalletPasswordDialog(file.getName(), WalletPasswordDialog.PasswordRequirement.LOAD);
                pwdDialog.initOwner(getDialogPane().getScene().getWindow());
                Optional<SecureString> optPwd = pwdDialog.showAndWait();
                if(optPwd.isEmpty()) {
                    return;
                }
                pwd = optPwd.get();
            }

            PqsbLock lock = PqsbVaultFile.load(path, pwd);
            clearLoadedSecrets();
            loadedVaultPath = path;
            loadedLock = lock;
            loadedPassphrase = pwd;

            vaultPathField.setText(path.toString());
            Network activeNet = Network.get();
            String expectedNet = PqsbLock.toEspressoNetworkName(activeNet);
            if(lock.getNetworkName() != null && !lock.getNetworkName().equalsIgnoreCase(expectedNet)) {
                AppServices.showWarningDialog("Network Mismatch",
                        "This PQSB vault was created for network '" + lock.getNetworkName()
                                + "', while Sparrow is currently running on '" + expectedNet + "'.\n\n"
                                + "Verify you are on the intended network before funding or spending.");
            }
            String bits = lock.getSecurityBits().map(b -> b + "-bit").orElse("custom");
            spendVariantLabel.setText(lock.getVariant().getDisplayName() + " — " + bits
                    + " (" + lock.getPositions() + " gates, " + lock.getCommitmentsCount() + " commitments)");
            spendAddressLabel.setText(lock.getAddressString(activeNet));

            if(lock.isSpent()) {
                spendStatusLabel.setText("ALREADY SPENT by " + lock.getSpentByTxid() + " (re-signing blocked for security)");
                boolean hasHex = lock.getSpendHex() != null && !lock.getSpendHex().isEmpty();
                openSavedSpendButton.setVisible(hasHex);
                openSavedSpendButton.setManaged(hasHex);
            } else {
                spendStatusLabel.setText("Unspent (ready for single spend)");
                openSavedSpendButton.setVisible(false);
                openSavedSpendButton.setManaged(false);
            }

            utxoCombo.getItems().clear();
            fetchUtxosButton.setDisable(!AppServices.isConnected());
            updateSpendControls();
        } catch(Exception ex) {
            log.error("Failed to open PQSB vault", ex);
            AppServices.showErrorDialog("Failed to Open PQSB Vault", ex.getMessage());
        }
    }

    private void openSavedSpendTransaction() {
        if(loadedLock == null || loadedLock.getSpendHex() == null) {
            return;
        }
        try {
            Transaction savedTx = new Transaction(Utils.hexToBytes(loadedLock.getSpendHex().trim()));
            setResult(savedTx);
            close();
        } catch(Exception ex) {
            AppServices.showErrorDialog("Invalid Saved Spend Transaction", ex.getMessage());
        }
    }

    private void fetchVaultUtxos() {
        if(loadedLock == null) {
            return;
        }
        Address vaultAddress = loadedLock.getAddress();
        Date since = null;
        if(Config.get().getServerType() == ServerType.BITCOIN_CORE) {
            WalletBirthDateDialog dateDialog = new WalletBirthDateDialog(null, true);
            dateDialog.initOwner(getDialogPane().getScene().getWindow());
            Optional<Date> optSince = dateDialog.showAndWait();
            if(optSince.isEmpty()) {
                return;
            }
            since = optSince.get();
        }

        ElectrumServer.AddressUtxosService utxosService = new ElectrumServer.AddressUtxosService(vaultAddress, since);
        utxosService.setOnSucceeded(ev -> {
            List<TransactionOutput> utxos = utxosService.getValue();
            utxoCombo.setItems(FXCollections.observableArrayList(utxos));
            if(utxos.isEmpty()) {
                AppServices.showWarningDialog("No UTXOs Found", "No unspent outputs were found at " + loadedLock.getAddressString(Network.get()) + ".");
            } else {
                utxoCombo.getSelectionModel().select(0);
                if(utxos.size() > 1) {
                    AppServices.showWarningDialog("Multiple UTXOs Detected",
                            "This one-time PQSB vault address received " + utxos.size() + " UTXOs.\n\n"
                                    + "A PQSB lock can only be spent ONCE safely. Spending a second UTXO from the same lock would weaken its post-quantum security.");
                }
            }
        });
        utxosService.setOnFailed(ev -> {
            Throwable root = Throwables.getRootCause(ev.getSource().getException());
            AppServices.showErrorDialog("UTXO Lookup Failed", root.getMessage());
        });

        if(Config.get().getServerType() == ServerType.BITCOIN_CORE) {
            ServiceProgressDialog progress = new ServiceProgressDialog("Address Scan", "Scanning PQSB vault address...", new DialogImage(DialogImage.Type.SPARROW), utxosService);
            progress.initOwner(getDialogPane().getScene().getWindow());
            AppServices.moveToActiveWindowScreen(progress);
        }
        utxosService.start();
    }

    private void browseExternalSolver() {
        FileChooser chooser = new FileChooser();
        chooser.setTitle("Select Espresso Native/GPU PQSB Solver Binary");
        Stage stage = new Stage();
        AppServices.moveToActiveWindowScreen(stage, 800, 450);
        File file = chooser.showOpenDialog(stage);
        if(file != null) {
            externalSolverField.setText(file.getAbsolutePath());
        }
    }

    private void updateSpendControls() {
        if(loadedLock == null) {
            feeSummaryLabel.setText("");
            signSpendButton.setDisable(true);
            return;
        }
        boolean canSign = !loadedLock.isSpent();
        Address dest = parseDestinationAddress();
        Long amount = parseManualAmount();
        boolean validOutpoint = parseManualOutpoint() != null;

        if(dest != null) {
            int maxVsize = loadedLock.maxSpendVsize(dest.getOutputScript());
            double rate = Math.max(1.0, feeRange.getFeeRate());
            long fee = (long) Math.ceil(maxVsize * rate);
            if(amount != null) {
                long outputVal = amount - fee;
                TransactionOutput probe = new TransactionOutput(new Transaction(), Math.max(0, outputVal), dest.getOutputScript());
                long dust = dest.getScriptType().getDustThreshold(probe, Transaction.DUST_RELAY_TX_FEE);
                feeSummaryLabel.setText(String.format("%.2f sat/vB × <=%d vB = %d sats (output: %d sats)", rate, maxVsize, fee, outputVal));
                if(outputVal <= dust) {
                    canSign = false;
                }
            } else {
                feeSummaryLabel.setText(String.format("%.2f sat/vB × <=%d vB = %d sats", rate, maxVsize, fee));
            }
        } else {
            feeSummaryLabel.setText("Enter a valid destination address");
            canSign = false;
        }

        signSpendButton.setDisable(!(canSign && validOutpoint && amount != null && amount > 0));
    }

    private void signSpendTransaction() {
        if(loadedLock == null || loadedLock.isSpent()) {
            AppServices.showErrorDialog("Cannot Sign", "This PQSB vault is already spent or not loaded.");
            return;
        }
        Outpoint outpoint = parseManualOutpoint();
        Long amount = parseManualAmount();
        Address dest = parseDestinationAddress();
        if(outpoint == null || amount == null || dest == null) {
            AppServices.showErrorDialog("Incomplete Spend Parameters", "Please specify a valid funding outpoint (txid:vout), amount in satoshis, and destination address.");
            return;
        }

        int maxVsize = loadedLock.maxSpendVsize(dest.getOutputScript());
        double rate = Math.max(1.0, feeRange.getFeeRate());
        long fee = (long) Math.ceil(maxVsize * rate);
        long outputAmount = amount - fee;
        TransactionOutput probe = new TransactionOutput(new Transaction(), outputAmount, dest.getOutputScript());
        long dust = dest.getScriptType().getDustThreshold(probe, Transaction.DUST_RELAY_TX_FEE);
        if(outputAmount <= dust) {
            AppServices.showErrorDialog("Insufficient Funds", "Output amount after fee (" + outputAmount + " sats) is below dust threshold (" + dust + " sats).");
            return;
        }

        Transaction template = PqsbLock.createSpendTemplate(outpoint.txid, outpoint.vout, outputAmount, dest.getOutputScript());
        String extSolverStr = externalSolverField.getText() == null ? "" : externalSolverField.getText().trim();
        Path extSolver = extSolverStr.isEmpty() ? null : Path.of(extSolverStr);

        Service<PqsbSolver.SolveResult> signingService = new Service<>() {
            @Override
            protected Task<PqsbSolver.SolveResult> createTask() {
                return new Task<>() {
                    @Override
                    protected PqsbSolver.SolveResult call() throws Exception {
                        updateMessage("Searching for post-quantum witness...");
                        PqsbSolver.ProgressListener listener = (tries, ratePerSec, seq, lt) ->
                                updateMessage(String.format("%,d tries (%,.0f tries/s) — seq %d", tries, ratePerSec, seq));
                        if(extSolver != null) {
                            return PqsbSolver.solveExternal(loadedLock, template, 0, amount, extSolver, this::isCancelled, listener);
                        }
                        return PqsbSolver.solve(loadedLock, template, 0, amount, 0, this::isCancelled, listener);
                    }
                };
            }
        };

        signingService.setOnSucceeded(ev -> {
            PqsbSolver.SolveResult result = signingService.getValue();
            try {
                Transaction signedTx = result.transaction();
                String txid = signedTx.getTxId().toString();
                String rawHex = Utils.bytesToHex(signedTx.bitcoinSerialize());
                loadedLock.markSpent(txid, rawHex);
                if(loadedVaultPath != null) {
                    PqsbVaultFile.save(loadedVaultPath, loadedLock, Network.get(), loadedPassphrase);
                }
                setResult(signedTx);
                close();
            } catch(Exception ex) {
                log.error("Signed PQSB spend but failed saving spent_by state", ex);
                AppServices.showErrorDialog("Vault Persistence Error",
                        "Transaction was signed, but saving spent state to disk failed: " + ex.getMessage());
            }
        });
        signingService.setOnFailed(ev -> {
            Throwable root = Throwables.getRootCause(ev.getSource().getException());
            log.error("PQSB signing failed", ev.getSource().getException());
            AppServices.showErrorDialog("PQSB Signing Failed", root.getMessage());
        });

        ServiceProgressDialog progressDialog = new ServiceProgressDialog(
                "Signing Espresso PQSB Spend",
                "Computing post-quantum SegWit signature...",
                new DialogImage(DialogImage.Type.SPARROW),
                signingService
        );
        progressDialog.initOwner(getDialogPane().getScene().getWindow());
        AppServices.moveToActiveWindowScreen(progressDialog);
        signingService.start();
    }

    private void runVerification() {
        try {
            String spendHex = verifySpendHexArea.getText().replaceAll("\\s+", "");
            if(spendHex.isEmpty()) {
                verifyOutputArea.setText("Enter a raw spend transaction hex to verify.");
                return;
            }
            Transaction spendTx = new Transaction(Utils.hexToBytes(spendHex));
            if(spendTx.getInputs().isEmpty()) {
                verifyOutputArea.setText("Transaction has no inputs.");
                return;
            }

            long amount;
            TransactionOutput prevOut = null;
            String fundHex = verifyFundingHexArea.getText().replaceAll("\\s+", "");
            if(!fundHex.isEmpty()) {
                Transaction fundTx = new Transaction(Utils.hexToBytes(fundHex));
                int vout = (int) spendTx.getInputs().get(0).getOutpoint().getIndex();
                if(vout < 0 || vout >= fundTx.getOutputs().size()) {
                    verifyOutputArea.setText("Funding transaction does not contain output index " + vout + ".");
                    return;
                }
                prevOut = fundTx.getOutputs().get(vout);
                amount = prevOut.getValue();
            } else {
                String amtStr = verifyAmountField.getText().trim();
                if(amtStr.isEmpty()) {
                    verifyOutputArea.setText("Provide either the funding transaction hex or the spent input amount in satoshis.");
                    return;
                }
                amount = Long.parseLong(amtStr);
            }

            StringBuilder report = new StringBuilder();
            report.append("Spend TxID: ").append(spendTx.getTxId()).append("\n");
            report.append("Virtual Size: ").append(spendTx.getVirtualSize()).append(" vB (weight ")
                    .append(spendTx.getWeightUnits()).append(" WU)\n");

            if(prevOut != null) {
                Script witnessScript = spendTx.getInputs().get(0).getWitness().getWitnessScript();
                boolean hashMatch = witnessScript != null
                        && ScriptType.P2WSH.isScriptType(prevOut.getScript())
                        && Arrays.equals(Sha256Hash.hash(witnessScript.getProgram()), prevOut.getScript().getPubKeyHash());
                report.append("P2WSH ScriptHash Match: ").append(hashMatch ? "PASS" : "FAIL").append("\n");
                if(!hashMatch) {
                    verifyOutputArea.setText(report.toString());
                    return;
                }
            }

            PqsbVerifier.VerificationResult ver = PqsbVerifier.verifySpend(spendTx, 0, amount);
            report.append("Consensus Script Verification: ").append(ver.valid() ? "VALID" : "INVALID").append("\n");
            report.append("Bitcoin Core Standard P2WSH Relay: ").append(ver.standard() ? "STANDARD" : "NON-STANDARD").append("\n");
            if(ver.scriptInfo() != null) {
                report.append("Detected Lock: ").append(ver.scriptInfo().getSummary()).append("\n");
                report.append("Witness Script Size: ").append(ver.scriptInfo().scriptBytes()).append(" bytes\n");
            } else {
                report.append("Detected Lock: Unrecognized script structure\n");
            }
            report.append("Script Ops: ").append(ver.opCount()).append(" / 201, Peak Stack: ").append(ver.peakStack()).append(" / 1000\n");
            if(ver.failureReason() != null) {
                report.append("Failure Reason: ").append(ver.failureReason()).append("\n");
            }
            if(!ver.relayWarnings().isEmpty()) {
                report.append("Relay Warnings: ").append(String.join("; ", ver.relayWarnings())).append("\n");
            }
            verifyOutputArea.setText(report.toString());
        } catch(Exception ex) {
            verifyOutputArea.setText("Verification error: " + ex.getMessage());
        }
    }

    private void showAddressQr(String address) {
        if(address == null || address.isEmpty()) {
            return;
        }
        QRDisplayDialog qrDialog = new QRDisplayDialog(null, null, address, false, false, QREncoding.RAW);
        qrDialog.initOwner(getDialogPane().getScene().getWindow());
        qrDialog.showAndWait();
    }

    private Address parseDestinationAddress() {
        try {
            String text = toAddressField.getText();
            if(text == null || text.isBlank()) {
                return null;
            }
            return Address.fromString(text.trim());
        } catch(InvalidAddressException e) {
            return null;
        }
    }

    private Long parseManualAmount() {
        try {
            String text = manualAmountField.getText();
            if(text == null || text.isBlank()) {
                return null;
            }
            long v = Long.parseLong(text.trim());
            return v > 0 ? v : null;
        } catch(NumberFormatException e) {
            return null;
        }
    }

    private Outpoint parseManualOutpoint() {
        String text = manualOutpointField.getText();
        if(text == null || !text.contains(":")) {
            return null;
        }
        String[] parts = text.trim().split(":");
        if(parts.length != 2 || parts[0].length() != 64) {
            return null;
        }
        try {
            Sha256Hash txid = Sha256Hash.wrap(parts[0]);
            long vout = Long.parseLong(parts[1]);
            if(vout < 0) {
                return null;
            }
            return new Outpoint(txid, vout);
        } catch(Exception e) {
            return null;
        }
    }

    private void clearLoadedSecrets() {
        if(loadedLock != null) {
            loadedLock.clearSecrets();
            loadedLock = null;
        }
        if(loadedPassphrase != null) {
            loadedPassphrase.clear();
            loadedPassphrase = null;
        }
        if(createdLock != null) {
            createdLock.clearSecrets();
            createdLock = null;
        }
    }

    private static Glyph getGlyph(FontAwesome5.Glyph glyph) {
        Glyph g = new Glyph(FontAwesome5.FONT_NAME, glyph);
        g.setFontSize(12);
        return g;
    }

    private record Outpoint(Sha256Hash txid, long vout) {}
}
