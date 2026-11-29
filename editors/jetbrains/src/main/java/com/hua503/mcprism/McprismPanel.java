package com.hua503.mcprism;

import com.google.gson.Gson;
import com.intellij.ide.BrowserUtil;
import com.intellij.openapi.progress.ProgressIndicator;
import com.intellij.openapi.progress.ProcessCanceledException;
import com.intellij.openapi.progress.Task;
import com.intellij.openapi.project.Project;
import com.intellij.openapi.ui.Messages;
import com.intellij.openapi.util.PropertiesComponent;
import com.intellij.openapi.vfs.LocalFileSystem;
import com.intellij.openapi.vfs.VirtualFile;
import com.intellij.openapi.fileEditor.FileEditorManager;
import com.intellij.openapi.fileEditor.OpenFileDescriptor;
import com.intellij.ui.components.JBLabel;
import com.intellij.ui.components.JBScrollPane;
import org.jetbrains.annotations.NotNull;

import javax.swing.BorderFactory;
import javax.swing.DefaultListCellRenderer;
import javax.swing.DefaultListModel;
import javax.swing.JButton;
import javax.swing.JList;
import javax.swing.JPanel;
import javax.swing.JSplitPane;
import javax.swing.JTextArea;
import javax.swing.ListSelectionModel;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.FlowLayout;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

final class McprismPanel extends JPanel {
    private static final String EXECUTABLE_KEY = "com.hua503.mcprism.executablePath";
    private static final String DEFAULT_EXECUTABLE = "mcprism";

    private final Project project;
    private final DefaultListModel<McprismReport.Finding> findings = new DefaultListModel<>();
    private final JList<McprismReport.Finding> findingList = new JList<>(findings);
    private final JTextArea details = new JTextArea();
    private final JBLabel status = new JBLabel("Open a source project and scan to review MCP security findings.");
    private boolean scanRunning;

    McprismPanel(Project project) {
        super(new BorderLayout(0, 8));
        this.project = project;
        setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        JButton scan = new JButton("Scan Project");
        scan.addActionListener(event -> startScan());
        JButton executable = new JButton("CLI Path…");
        executable.addActionListener(event -> configureExecutable());
        JButton install = new JButton("Install CLI");
        install.addActionListener(event -> BrowserUtil.browse("https://github.com/HUA503/mcprism#install"));

        JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        toolbar.add(scan);
        toolbar.add(executable);
        toolbar.add(install);
        add(toolbar, BorderLayout.NORTH);

        findingList.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        findingList.setCellRenderer(new FindingRenderer());
        findingList.addListSelectionListener(event -> showSelectedFinding());
        findingList.addMouseListener(new java.awt.event.MouseAdapter() {
            @Override
            public void mouseClicked(java.awt.event.MouseEvent event) {
                if (event.getClickCount() == 2) {
                    openSelectedFinding();
                }
            }
        });

        details.setEditable(false);
        details.setLineWrap(true);
        details.setWrapStyleWord(true);
        JSplitPane split = new JSplitPane(
                JSplitPane.VERTICAL_SPLIT,
                new JBScrollPane(findingList),
                new JBScrollPane(details)
        );
        split.setResizeWeight(0.68);
        add(split, BorderLayout.CENTER);
        add(status, BorderLayout.SOUTH);
    }

    void startScan() {
        if (scanRunning || project.getBasePath() == null) {
            return;
        }
        scanRunning = true;
        findings.clear();
        details.setText("");
        status.setText("Scanning project source…");

        new Task.Backgroundable(project, "Scanning MCP server source with mcprism", true) {
            private McprismReport report;
            private String error;
            private boolean missingExecutable;

            @Override
            public void run(@NotNull ProgressIndicator indicator) {
                try {
                    report = runMcprism(indicator);
                } catch (IOException exception) {
                    error = exception.getMessage();
                    String message = exception.getMessage();
                    missingExecutable = exception.getCause() instanceof java.io.FileNotFoundException
                            || message != null && (message.contains("CreateProcess error=2")
                            || message.contains("error=2,")
                            || message.toLowerCase(java.util.Locale.ROOT).contains("no such file or directory"));
                } catch (InterruptedException exception) {
                    Thread.currentThread().interrupt();
                    error = "The scan was interrupted.";
                } catch (ProcessCanceledException exception) {
                    throw exception;
                } catch (RuntimeException exception) {
                    error = exception.getMessage();
                }
            }

            @Override
            public void onSuccess() {
                scanRunning = false;
                if (error != null) {
                    status.setText("Scan failed: " + error);
                    if (missingExecutable) {
                        showMissingExecutableHelp();
                    }
                    return;
                }
                for (McprismReport.Finding finding : report.findings()) {
                    findings.addElement(finding);
                }
                status.setText(report.findings().size() + " finding(s). Double-click a source finding to open its location.");
                if (!findings.isEmpty()) {
                    findingList.setSelectedIndex(0);
                }
            }

            @Override
            public void onCancel() {
                scanRunning = false;
                status.setText("Scan canceled.");
            }
        }.queue();
    }

    private McprismReport runMcprism(ProgressIndicator indicator) throws IOException, InterruptedException {
        Path root = Path.of(project.getBasePath()).toAbsolutePath().normalize();
        if (!Files.isDirectory(root)) {
            throw new IOException("The project directory no longer exists: " + root);
        }
        String executable = PropertiesComponent.getInstance(project).getValue(EXECUTABLE_KEY, DEFAULT_EXECUTABLE);
        Process process = new ProcessBuilder(executable, "vet", "--format", "json", root.toString())
                .directory(root.toFile())
                .start();
        CompletableFuture<byte[]> stdout = readOutput(process.getInputStream());
        CompletableFuture<byte[]> stderr = readOutput(process.getErrorStream());

        while (!process.waitFor(100, TimeUnit.MILLISECONDS)) {
            if (indicator.isCanceled()) {
                process.destroyForcibly();
                throw new com.intellij.openapi.progress.ProcessCanceledException();
            }
            indicator.setText("Scanning " + root.getFileName());
        }

        String json = new String(stdout.join(), StandardCharsets.UTF_8);
        String errorOutput = new String(stderr.join(), StandardCharsets.UTF_8).trim();
        McprismReport report;
        try {
            report = new Gson().fromJson(json, McprismReport.class);
        } catch (RuntimeException exception) {
            throw new IOException(errorOutput.isEmpty()
                    ? "mcprism returned invalid JSON (exit code " + process.exitValue() + ")."
                    : errorOutput, exception);
        }
        if (report == null || report.results == null) {
            throw new IOException(errorOutput.isEmpty()
                    ? "mcprism returned an empty report (exit code " + process.exitValue() + ")."
                    : errorOutput);
        }
        if (process.exitValue() > 1) {
            throw new IOException(errorOutput.isEmpty()
                    ? "mcprism exited with code " + process.exitValue() + "."
                    : errorOutput);
        }
        return report;
    }

    private static CompletableFuture<byte[]> readOutput(java.io.InputStream stream) {
        return CompletableFuture.supplyAsync(() -> {
            try (stream; ByteArrayOutputStream output = new ByteArrayOutputStream()) {
                stream.transferTo(output);
                return output.toByteArray();
            } catch (IOException exception) {
                throw new RuntimeException(exception);
            }
        });
    }

    private void configureExecutable() {
        String current = PropertiesComponent.getInstance(project).getValue(EXECUTABLE_KEY, DEFAULT_EXECUTABLE);
        String value = Messages.showInputDialog(
                project,
                "Executable name or full path to the mcprism command-line tool:",
                "mcprism CLI Path",
                null,
                current,
                null
        );
        if (value != null && !value.isBlank()) {
            PropertiesComponent.getInstance(project).setValue(EXECUTABLE_KEY, value.trim());
            status.setText("Saved CLI path: " + value.trim());
        }
    }

    private void showMissingExecutableHelp() {
        int choice = Messages.showDialog(
                project,
                "Install the mcprism CLI or set its full path with the CLI Path button.",
                "mcprism CLI Not Found",
                new String[]{"Open Install Guide", "Configure CLI Path", "Close"},
                0,
                Messages.getErrorIcon()
        );
        if (choice == 0) {
            BrowserUtil.browse("https://github.com/HUA503/mcprism#install");
        } else if (choice == 1) {
            configureExecutable();
        }
    }

    private void showSelectedFinding() {
        McprismReport.Finding finding = findingList.getSelectedValue();
        if (finding == null) {
            details.setText("");
            return;
        }
        StringBuilder text = new StringBuilder();
        text.append(finding.ruleId).append(" · ").append(finding.severity).append('\n');
        text.append(finding.location == null ? "" : finding.location).append("\n\n");
        text.append(finding.description == null ? "" : finding.description).append("\n\n");
        if (finding.evidence != null && !finding.evidence.isBlank()) {
            text.append(finding.evidence).append("\n\n");
        }
        text.append("Advice: ").append(finding.advice == null ? "" : finding.advice);
        details.setText(text.toString());
        details.setCaretPosition(0);
    }

    private void openSelectedFinding() {
        McprismReport.Finding finding = findingList.getSelectedValue();
        if (finding == null || finding.location == null) {
            return;
        }
        int separator = finding.location.lastIndexOf(':');
        if (separator < 1) {
            return;
        }
        int line;
        try {
            line = Integer.parseInt(finding.location.substring(separator + 1));
        } catch (NumberFormatException ignored) {
            return;
        }
        Path root = Path.of(project.getBasePath()).toAbsolutePath().normalize();
        Path file = root.resolve(finding.location.substring(0, separator)).normalize();
        if (!file.startsWith(root)) {
            return;
        }
        VirtualFile virtualFile = LocalFileSystem.getInstance().findFileByNioFile(file);
        if (virtualFile != null) {
            FileEditorManager.getInstance(project).openTextEditor(
                    new OpenFileDescriptor(project, virtualFile, Math.max(0, line - 1), 0),
                    true
            );
        }
    }

    private static final class FindingRenderer extends DefaultListCellRenderer {
        @Override
        public Component getListCellRendererComponent(
                javax.swing.JList<?> list,
                Object value,
                int index,
                boolean selected,
                boolean cellHasFocus
        ) {
            Component component = super.getListCellRendererComponent(list, value, index, selected, cellHasFocus);
            if (component instanceof javax.swing.JLabel label && value instanceof McprismReport.Finding finding) {
                label.setText(finding.toString());
                label.setToolTipText(finding.location);
            }
            return component;
        }
    }
}
