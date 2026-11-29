package com.hua503.mcprism;

import com.intellij.openapi.actionSystem.AnAction;
import com.intellij.openapi.actionSystem.AnActionEvent;
import com.intellij.openapi.project.Project;
import com.intellij.openapi.wm.ToolWindow;
import com.intellij.openapi.wm.ToolWindowManager;
import org.jetbrains.annotations.NotNull;

public final class ScanProjectAction extends AnAction {
    @Override
    public void update(@NotNull AnActionEvent event) {
        Project project = event.getProject();
        event.getPresentation().setEnabledAndVisible(
                project != null && project.getBasePath() != null
        );
    }

    @Override
    public void actionPerformed(@NotNull AnActionEvent event) {
        Project project = event.getProject();
        if (project == null) {
            return;
        }
        ToolWindow toolWindow = ToolWindowManager.getInstance(project).getToolWindow("mcprism");
        if (toolWindow == null) {
            return;
        }
        toolWindow.show(() -> {
            if (toolWindow.getContentManager().getContentCount() > 0) {
                Object component = toolWindow.getContentManager().getContent(0).getComponent();
                if (component instanceof McprismPanel panel) {
                    panel.startScan();
                }
            }
        });
    }
}
