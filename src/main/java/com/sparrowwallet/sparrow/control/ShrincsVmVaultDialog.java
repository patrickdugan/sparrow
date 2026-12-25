package com.sparrowwallet.sparrow.control;

import com.sparrowwallet.drongo.Network;
import com.sparrowwallet.drongo.psbt.PSBT;
import com.sparrowwallet.drongo.psbt.PSBTInput;
import com.sparrowwallet.drongo.shrincs.*;
import com.sparrowwallet.drongo.wallet.Wallet;
import com.sparrowwallet.sparrow.AppServices;
import com.sparrowwallet.sparrow.glyphfont.FontAwesome5;
import com.sparrowwallet.sparrow.io.ShrincsVaultFile;
import javafx.collections.FXCollections;
import javafx.concurrent.Task;
import javafx.scene.control.*;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.stage.DirectoryChooser;
import javafx.stage.FileChooser;
import org.controlsfx.glyphfont.Glyph;
import tornadofx.control.Field;
import tornadofx.control.Fieldset;
import tornadofx.control.Form;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;

/**
 * Dialog for managing Stateful ~600 B SHRINCS vaults, SHRINCVM applications (Rubin, Ark, UTXORef,
 * LN-DLC, Lightninger BETA-01), and dual-mode state enforcement ({@code FSM_ONLY} vs.
 * {@code ZK_BOUND} WHIR/BitVM3 vs. {@code HYBRID_ESCALATING}) inside Sparrow Wallet.
 *
 * Research/qualification tool only: {@code custody_authorized=false}, {@code mainnet_allowed=false}.
 */
public class ShrincsVmVaultDialog extends Dialog<PSBT> {
    private final TextField repoPathField;
    private final TextField pythonPathField;

    // Tab 1: Create Vault
    private final ComboBox<ShrincsProfile> profileCombo;
    private final ComboBox<ShrincsStateMode> modeCombo;
    private final CheckBox encryptCheck;
    private final TextArea createOutputArea;

    // Tab 2: Spend & RBF
    private final TextField spendTxidField;
    private final TextField spendInSatField;
    private final TextField spendOutSatField;
    private final CheckBox spendRbfCheck;
    private final TextField spendRbfBumpField;
    private final TextArea spendOutputArea;
    private PSBT lastSignedPsbt;

    // Tab 3: SHRINCVM Apps
    private final ComboBox<ShrincsAppId> appCombo;
    private final ComboBox<ShrincsStateMode> appModeCombo;
    private final TextField appAmountField;
    private final TextArea appOutputArea;

    // Tab 4: FSM vs ZK Comparison
    private final CheckBox includeBitvm3Check;
    private final TextArea compareOutputArea;

    // Tab 5: Verify PSBT
    private final TextArea verifyPsbtArea;
    private final TextArea verifyResultArea;

    public ShrincsVmVaultDialog(Wallet activeWallet) {
        final DialogPane dialogPane = getDialogPane();
        dialogPane.getStylesheets().add(AppServices.class.getResource("general.css").toExternalForm());
        dialogPane.getStylesheets().add(AppServices.class.getResource("dialog.css").toExternalForm());
        AppServices.setStageIcon(dialogPane.getScene().getWindow());

        setTitle("Stateful SHRINCS & SHRINCVM Vault (FSM vs. ZK)");
        dialogPane.setHeaderText("Stateful ~600 B SHRINCS Vault + SHRINCVM App Host (Regtest/Signet Qualification)");
        Glyph shield = new Glyph(FontAwesome5.FONT_NAME, FontAwesome5.Glyph.LOCK);
        shield.setFontSize(40);
        dialogPane.setGraphic(new DecorativePane(shield));

        repoPathField = new TextField(System.getProperty("shrincvm.repo.dir", ""));
        repoPathField.setPromptText("Path to SHRINCVM repository (containing sparrow_adapter/)");
        HBox.setHgrow(repoPathField, Priority.ALWAYS);
        pythonPathField = new TextField(System.getProperty("shrincvm.python", "python"));

        TabPane tabPane = new TabPane();
        tabPane.setTabClosingPolicy(TabPane.TabClosingPolicy.UNAVAILABLE);

        // ---- Tab 1: Create Vault ----
        Form createForm = new Form();
        Fieldset createFs = new Fieldset();
        createFs.setSpacing(8);

        Field repoField = new Field();
        repoField.setText("SHRINCVM Repo:");
        Button browseRepoBtn = new Button("Browse...");
        browseRepoBtn.setOnAction(e -> {
            DirectoryChooser dc = new DirectoryChooser();
            dc.setTitle("Select SHRINCVM Repository");
            File dir = dc.showDialog(dialogPane.getScene().getWindow());
            if(dir != null) repoPathField.setText(dir.getAbsolutePath());
        });
        repoField.getInputs().add(new HBox(6, repoPathField, browseRepoBtn));

        Field pyField = new Field();
        pyField.setText("Python Binary:");
        pyField.getInputs().add(pythonPathField);

        Field profField = new Field();
        profField.setText("FXMSS Profile:");
        profileCombo = new ComboBox<>(FXCollections.observableArrayList(ShrincsProfile.values()));
        profileCombo.setValue(ShrincsProfile.WALLET_SINGLE_UTXO_600);
        profileCombo.setMaxWidth(Double.MAX_VALUE);
        profField.getInputs().add(profileCombo);

        Field modeField = new Field();
        modeField.setText("State Mode:");
        modeCombo = new ComboBox<>(FXCollections.observableArrayList(ShrincsStateMode.values()));
        modeCombo.setValue(ShrincsStateMode.HYBRID_ESCALATING);
        modeCombo.setMaxWidth(Double.MAX_VALUE);
        modeField.getInputs().add(modeCombo);

        Field encField = new Field();
        encField.setText("Persistence:");
        encryptCheck = new CheckBox("Encrypt vault with Argon2id + AES-256-GCM (.shrincs)");
        encryptCheck.setSelected(true);
        encField.getInputs().add(encryptCheck);

        Field genField = new Field();
        genField.setText("");
        Button createBtn = new Button("Generate & Save Stateful SHRINCS Vault...");
        createBtn.setOnAction(e -> runCreateVault());
        genField.getInputs().add(createBtn);

        createOutputArea = new TextArea();
        createOutputArea.setEditable(false);
        createOutputArea.setPrefRowCount(8);
        Field outField = new Field();
        outField.setText("Vault Receipt:");
        outField.getInputs().add(createOutputArea);

        createFs.getChildren().addAll(repoField, pyField, profField, modeField, encField, genField, outField);
        createForm.getChildren().add(createFs);
        tabPane.getTabs().add(new Tab("Create Vault", createForm));

        // ---- Tab 2: Spend & RBF ----
        Form spendForm = new Form();
        Fieldset spendFs = new Fieldset();
        spendFs.setSpacing(8);

        spendTxidField = new TextField("1111111111111111111111111111111111111111111111111111111111111111");
        spendInSatField = new TextField("500000");
        spendOutSatField = new TextField("498000");
        spendRbfCheck = new CheckBox("Signal RBF & execute safe leaf #0 -> #1 fee bump (548 B -> 564 B)");
        spendRbfCheck.setSelected(true);
        spendRbfBumpField = new TextField("1000");

        Field txidField = new Field();
        txidField.setText("Funding TXID:");
        txidField.getInputs().add(spendTxidField);
        Field inSatF = new Field();
        inSatF.setText("Input (sat):");
        inSatF.getInputs().add(spendInSatField);
        Field outSatF = new Field();
        outSatF.setText("Output (sat):");
        outSatF.getInputs().add(spendOutSatField);
        Field rbfF = new Field();
        rbfF.setText("RBF Bump:");
        rbfF.getInputs().add(spendRbfCheck);
        Field bumpF = new Field();
        bumpF.setText("Bump Delta (sat):");
        bumpF.getInputs().add(spendRbfBumpField);

        Button signBtn = new Button("Sign Stateful SHRINCS PSBT (All-or-None Preflight)");
        signBtn.setOnAction(e -> runSignPsbt());
        Field signBtnF = new Field();
        signBtnF.setText("");
        signBtnF.getInputs().add(signBtn);

        spendOutputArea = new TextArea();
        spendOutputArea.setEditable(false);
        spendOutputArea.setPrefRowCount(8);
        Field spendOutF = new Field();
        spendOutF.setText("PSBT & State:");
        spendOutF.getInputs().add(spendOutputArea);

        spendFs.getChildren().addAll(txidField, inSatF, outSatF, rbfF, bumpF, signBtnF, spendOutF);
        spendForm.getChildren().add(spendFs);
        tabPane.getTabs().add(new Tab("Spend & RBF", spendForm));

        // ---- Tab 3: SHRINCVM Apps ----
        Form appForm = new Form();
        Fieldset appFs = new Fieldset();
        appFs.setSpacing(8);

        appCombo = new ComboBox<>(FXCollections.observableArrayList(
                ShrincsAppId.RUBIN_STATE,
                ShrincsAppId.ARK,
                ShrincsAppId.UTXOREF,
                ShrincsAppId.LN_SETTLEMENT,
                ShrincsAppId.LIGHTNINGER_BETA
        ));
        appCombo.setValue(ShrincsAppId.LIGHTNINGER_BETA);
        appCombo.setMaxWidth(Double.MAX_VALUE);

        appModeCombo = new ComboBox<>(FXCollections.observableArrayList(ShrincsStateMode.values()));
        appModeCombo.setValue(ShrincsStateMode.HYBRID_ESCALATING);
        appModeCombo.setMaxWidth(Double.MAX_VALUE);

        appAmountField = new TextField("200000");

        Field aSel = new Field();
        aSel.setText("SHRINCVM App:");
        aSel.getInputs().add(appCombo);
        Field aMode = new Field();
        aMode.setText("State Mode:");
        aMode.getInputs().add(appModeCombo);
        Field aAmt = new Field();
        aAmt.setText("Amount (sat):");
        aAmt.getInputs().add(appAmountField);

        Button dispatchBtn = new Button("Dispatch Typed App Transition on ShrincsAppVm");
        dispatchBtn.setOnAction(e -> runDispatchApp());
        Field dBtnF = new Field();
        dBtnF.setText("");
        dBtnF.getInputs().add(dispatchBtn);

        appOutputArea = new TextArea();
        appOutputArea.setEditable(false);
        appOutputArea.setPrefRowCount(9);
        Field aOutF = new Field();
        aOutF.setText("VM Dispatch:");
        aOutF.getInputs().add(appOutputArea);

        appFs.getChildren().addAll(aSel, aMode, aAmt, dBtnF, aOutF);
        appForm.getChildren().add(appFs);
        tabPane.getTabs().add(new Tab("SHRINCVM Apps", appForm));

        // ---- Tab 4: FSM vs ZK Comparison ----
        Form cmpForm = new Form();
        Fieldset cmpFs = new Fieldset();
        cmpFs.setSpacing(8);

        includeBitvm3Check = new CheckBox("Include BitVM3 Free-XOR Half-Gates state_leaf_increment (45,918 AND / 1.67 MB)");
        includeBitvm3Check.setSelected(true);
        Field b3F = new Field();
        b3F.setText("BitVM3 Garbled:");
        b3F.getInputs().add(includeBitvm3Check);

        Button cmpBtn = new Button("Run Head-to-Head FSM_ONLY vs. ZK_BOUND vs. HYBRID Comparison");
        cmpBtn.setOnAction(e -> runCompareModes());
        Field cBtnF = new Field();
        cBtnF.setText("");
        cBtnF.getInputs().add(cmpBtn);

        compareOutputArea = new TextArea();
        compareOutputArea.setEditable(false);
        compareOutputArea.setPrefRowCount(12);
        Field cOutF = new Field();
        cOutF.setText("Comparison:");
        cOutF.getInputs().add(compareOutputArea);

        cmpFs.getChildren().addAll(b3F, cBtnF, cOutF);
        cmpForm.getChildren().add(cmpFs);
        tabPane.getTabs().add(new Tab("FSM vs. ZK", cmpForm));

        // ---- Tab 5: Verify SHRINCS PSBT ----
        Form verForm = new Form();
        Fieldset verFs = new Fieldset();
        verFs.setSpacing(8);

        verifyPsbtArea = new TextArea();
        verifyPsbtArea.setPromptText("Paste Base64 BIP-174 PSBT containing proprietary SHRN Stateful SHRINCS fields");
        verifyPsbtArea.setPrefRowCount(5);
        Field vInF = new Field();
        vInF.setText("PSBT (Base64):");
        vInF.getInputs().add(verifyPsbtArea);

        Button verBtn = new Button("Verify SHRINCS PSBT Proprietary Commitments");
        verBtn.setOnAction(e -> runVerifyPsbt());
        Field vBtnF = new Field();
        vBtnF.setText("");
        vBtnF.getInputs().add(verBtn);

        verifyResultArea = new TextArea();
        verifyResultArea.setEditable(false);
        verifyResultArea.setPrefRowCount(8);
        Field vOutF = new Field();
        vOutF.setText("Verification:");
        vOutF.getInputs().add(verifyResultArea);

        verFs.getChildren().addAll(vInF, vBtnF, vOutF);
        verForm.getChildren().add(verFs);
        tabPane.getTabs().add(new Tab("Verify PSBT", verForm));

        dialogPane.setContent(tabPane);
        ButtonType openPsbtButton = new ButtonType("Open Signed PSBT", ButtonBar.ButtonData.OK_DONE);
        dialogPane.getButtonTypes().addAll(openPsbtButton, ButtonType.CLOSE);
        dialogPane.setPrefWidth(760);
        dialogPane.setPrefHeight(600);

        setResultConverter(btn -> btn == openPsbtButton ? lastSignedPsbt : null);
    }

    private ShrincsVmBridge bridge() throws ShrincsException {
        String repo = repoPathField.getText() == null ? "" : repoPathField.getText().trim();
        if(repo.isEmpty()) {
            throw new ShrincsException("MISSING_REPO_DIR", "Specify the SHRINCVM repository path on the Create Vault tab");
        }
        return new ShrincsVmBridge(Path.of(repo), pythonPathField.getText().trim());
    }

    private void runCreateVault() {
        FileChooser fc = new FileChooser();
        fc.setTitle("Save Stateful SHRINCS Vault");
        fc.setInitialFileName(encryptCheck.isSelected() ? "sparrow-vault.shrincs" : "sparrow-vault.shrincs.json");
        File dest = fc.showSaveDialog(getDialogPane().getScene().getWindow());
        if(dest == null) return;

        CharSequence passphrase = null;
        if(encryptCheck.isSelected()) {
            TextInputDialog pwDialog = new TextInputDialog();
            pwDialog.setTitle("Encrypt Stateful SHRINCS Vault");
            pwDialog.setHeaderText("Enter Argon2id + AES-256-GCM passphrase");
            Optional<String> pw = pwDialog.showAndWait();
            if(pw.isEmpty() || pw.get().isEmpty()) return;
            passphrase = pw.get();
        }

        final CharSequence finalPass = passphrase;
        final ShrincsProfile profile = profileCombo.getValue();
        final ShrincsStateMode mode = modeCombo.getValue();
        final String netName = ShrincsVault.toNetworkName(Network.get() == Network.MAINNET ? Network.REGTEST : Network.get());

        runAsync(createOutputArea, () -> {
            Path workDir = Files.createTempDirectory("sparrow-shrincs-create-");
            ShrincsVmBridge.BridgeResult res = bridge().createVault(workDir, "sparrow-ui-vault", netName, profile, mode, null);
            if(!res.ok()) {
                return "FAILED:\n" + res.rawJson();
            }
            var f = res.topLevelFields();
            ShrincsVault vault = new ShrincsVault(
                    f.getOrDefault("vault_id", "sparrow-ui-vault"),
                    netName,
                    profile,
                    mode,
                    500_000L,
                    false,
                    f.get("pubkey48_hex"),
                    f.get("origin_path"),
                    f.get("script_pubkey_hex"),
                    f.get("descriptor_summary"),
                    0,
                    "GENESIS",
                    f.get("state_root_hex"),
                    f.get("merkle_nv_anchor_hex"),
                    null
            );
            ShrincsVaultFile.save(dest.toPath(), vault, finalPass);
            return "Saved Stateful SHRINCS vault (" + mode.getWireId() + ") to " + dest.getName() + "\n" + res.rawJson();
        });
    }

    private void runSignPsbt() {
        final ShrincsProfile profile = profileCombo.getValue();
        final ShrincsStateMode mode = modeCombo.getValue();
        final String txid = spendTxidField.getText().trim();
        final long inSat = Long.parseLong(spendInSatField.getText().trim());
        final long outSat = Long.parseLong(spendOutSatField.getText().trim());
        final boolean rbf = spendRbfCheck.isSelected();
        final long bump = rbf ? Long.parseLong(spendRbfBumpField.getText().trim()) : 0L;

        runAsync(spendOutputArea, () -> {
            Path workDir = Files.createTempDirectory("sparrow-shrincs-sign-");
            ShrincsVmBridge.BridgeResult res = bridge().signPsbt(
                    workDir, "sparrow-spend-vault", "regtest", profile, mode,
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", txid, 0, inSat, outSat, rbf, bump,
                    "sparrow_wallet", "enumerated_fsm"
            );
            if(res.ok() && res.rawJson().contains("\"psbt_b64\"")) {
                int idx = res.rawJson().indexOf("\"psbt_b64\"");
                int colon = res.rawJson().indexOf(':', idx + 10);
                int q1 = colon > 0 ? res.rawJson().indexOf('"', colon + 1) : -1;
                int q2 = q1 > 0 ? res.rawJson().indexOf('"', q1 + 1) : -1;
                if(q2 > q1) {
                    String b64 = res.rawJson().substring(q1 + 1, q2);
                    lastSignedPsbt = ShrincsVmBridge.parsePsbtFromBase64(b64);
                }
            }
            return res.rawJson();
        });
    }

    private void runDispatchApp() {
        final ShrincsAppId app = appCombo.getValue();
        final ShrincsStateMode mode = appModeCombo.getValue();
        final long amt = Long.parseLong(appAmountField.getText().trim());
        runAsync(appOutputArea, () -> {
            Path workDir = Files.createTempDirectory("sparrow-shrincs-app-");
            ShrincsVmBridge.BridgeResult res = bridge().dispatchApp(
                    workDir, "sparrow-ui-host", "regtest", ShrincsProfile.CONTRACT_BITVM_600,
                    mode, app.getWireId(), "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    "2222222222222222222222222222222222222222222222222222222222222222",
                    amt, 1_000L
            );
            return res.rawJson();
        });
    }

    private void runCompareModes() {
        final boolean includeB3 = includeBitvm3Check.isSelected();
        runAsync(compareOutputArea, () -> bridge().compareModes(includeB3).rawJson());
    }

    private void runVerifyPsbt() {
        try {
            PSBT psbt = ShrincsVmBridge.parsePsbtFromBase64(verifyPsbtArea.getText());
            StringBuilder sb = new StringBuilder();
            sb.append("PSBT Inputs: ").append(psbt.getPsbtInputs().size()).append("\n");
            for(int i = 0; i < psbt.getPsbtInputs().size(); i++) {
                PSBTInput in = psbt.getPsbtInputs().get(i);
                ShrincsPsbtFields.VerificationResult ver = ShrincsPsbtFields.verifyPsbtInput(psbt, in);
                sb.append("Input #").append(i).append(": ").append(ver.valid() ? "VERIFIED" : "INVALID")
                        .append("\n");
                if(ver.info() != null) {
                    sb.append("  Summary: ").append(ver.info().getSummary()).append("\n");
                    sb.append("  Mode: ").append(ver.info().mode()).append("\n");
                    sb.append("  State Root: ").append(ver.info().stateRootHex()).append("\n");
                    sb.append("  NV Merkle Anchor: ").append(ver.info().merkleNvAnchorHex()).append("\n");
                    sb.append("  FSM Edge Digest: ").append(ver.info().fsmEdgeDigestHex()).append("\n");
                    if(!ver.info().vmEnvelopeSha256().isEmpty()) {
                        sb.append("  SHRINCVM Envelope SHA-256: ").append(ver.info().vmEnvelopeSha256()).append("\n");
                    }
                    if(ver.info().isZkBound()) {
                        sb.append("  ZK Receipt SHA-256 (WHIR/BitVM3): ").append(ver.info().zkReceiptSha256()).append("\n");
                    }
                }
                if(!ver.valid()) {
                    sb.append("  Reason: ").append(ver.failureReason()).append("\n");
                }
            }
            verifyResultArea.setText(sb.toString());
        } catch(Exception e) {
            verifyResultArea.setText("Verification Error: " + e.getMessage());
        }
    }

    @FunctionalInterface
    private interface ThrowingSupplier {
        String get() throws Exception;
    }

    private void runAsync(TextArea target, ThrowingSupplier work) {
        target.setText("Running SHRINCVM operation...");
        Task<String> task = new Task<>() {
            @Override
            protected String call() throws Exception {
                return work.get();
            }
        };
        task.setOnSucceeded(e -> target.setText(task.getValue()));
        task.setOnFailed(e -> target.setText("Error: " + task.getException().getMessage()));
        Thread t = new Thread(task, "sparrow-shrincs-bridge");
        t.setDaemon(true);
        t.start();
    }
}
