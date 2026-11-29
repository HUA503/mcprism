package com.hua503.mcprism;

import java.util.ArrayList;
import java.util.List;

final class McprismReport {
    List<Result> results = new ArrayList<>();

    List<Finding> findings() {
        List<Finding> findings = new ArrayList<>();
        if (results == null) {
            return findings;
        }
        for (Result result : results) {
            if (result != null && result.findings != null) {
                findings.addAll(result.findings);
            }
        }
        return findings;
    }

    static final class Result {
        List<Finding> findings;
    }

    static final class Finding {
        String ruleId;
        String title;
        String severity;
        String location;
        String evidence;
        String description;
        String advice;

        @Override
        public String toString() {
            return "[" + value(severity) + "] " + value(ruleId) + "  " + value(title);
        }

        private static String value(String text) {
            return text == null ? "" : text;
        }
    }
}
