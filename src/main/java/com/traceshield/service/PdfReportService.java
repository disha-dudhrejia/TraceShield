package com.traceshield.service;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;

import com.lowagie.text.Document;
import com.lowagie.text.DocumentException;
import com.lowagie.text.Element;
import com.lowagie.text.Font;
import com.lowagie.text.PageSize;
import com.lowagie.text.Paragraph;
import com.lowagie.text.Phrase;
import com.lowagie.text.Rectangle;

import com.lowagie.text.pdf.ColumnText;
import com.lowagie.text.pdf.PdfPCell;
import com.lowagie.text.pdf.PdfPTable;
import com.lowagie.text.pdf.PdfWriter;
import com.lowagie.text.pdf.PdfPageEventHelper;
import com.lowagie.text.pdf.PdfContentByte;

import com.traceshield.model.AdminActivityLog;
import com.traceshield.model.ScanHistory;

import org.springframework.stereotype.Service;

import java.awt.Color;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Map;

@Service
public class PdfReportService {

    private final ObjectMapper objectMapper = new ObjectMapper();

    // TraceShield cream-brown theme

    private static final Color CREAM =
            new Color(250, 246, 238);

    private static final Color LIGHT_BROWN =
            new Color(237, 224, 207);

    private static final Color DARK_BROWN =
            new Color(83, 55, 39);

    private static final Color MEDIUM_BROWN =
            new Color(143, 103, 75);

    private static final Color GREEN =
            new Color(46, 125, 50);

    private static final Color RED =
            new Color(183, 55, 45);

    private static final Color TEXT_COLOR =
            new Color(55, 45, 38);

    private final String[] headers = {
        "Content Security Policy (CSP)",
        "HTTP Strict Transport Security (HSTS)",
        "X-Content-Type-Options",
        "Referrer Policy",
        "Permissions Policy",
        "X-Frame-Options",
        "Cross-Origin-Opener-Policy (COOP)",
        "Cross-Origin-Resource-Policy (CORP)",
        "Cross-Origin-Embedder-Policy (COEP)",
        "X-Permitted-Cross-Domain-Policies"
    };

    // ==========================================
    // WEBSITE SECURITY ASSESSMENT PDF
    // ==========================================

    public byte[] generateReport(ScanHistory scan)
            throws IOException {

        ByteArrayOutputStream output =
                new ByteArrayOutputStream();

        Document document = new Document(
                PageSize.A4, 40, 40, 45, 45);

        try {

            PdfWriter writer =
                    PdfWriter.getInstance(document, output);

            writer.setPageEvent(new ReportFooter());

            document.open();

            Map<String, String> results =
                    objectMapper.readValue(
                            scan.getResultsJson(),
                            new TypeReference<Map<String, String>>() {}
                    );

            int score = scan.getSecurityScore();
            String grade = scan.getSecurityGrade();

            String gradeRating = switch (grade) {
                case "A" -> "Excellent";
                case "B" -> "Good";
                case "C" -> "Average";
                case "D" -> "Poor";
                default -> "Critical";
            };

            String risk = scan.getRiskLevel();

            long presentCount = 0;
            long missingCount = 0;

            for (String header : headers) {

                if ("PRESENT".equals(results.get(header))) {
                    presentCount++;
                } else if ("MISSING".equals(results.get(header))) {
                    missingCount++;
                }
            }

            // PAGE 1: EXECUTIVE SUMMARY

            addBrandHeader(document);

            addCenteredTitle(
                    document,
                    "WEBSITE SECURITY",
                    "ASSESSMENT REPORT"
            );

            addParagraph(
                    document,
                    "CONFIDENTIAL TECHNICAL ASSESSMENT",
                    9,
                    Font.BOLD,
                    MEDIUM_BROWN,
                    Element.ALIGN_CENTER
            );

            addSpace(document, 18);

            addSectionTitle(
                    document,
                    "1. Assessment Information"
            );

            PdfPTable infoTable = new PdfPTable(2);

            infoTable.setWidthPercentage(100);
            infoTable.setWidths(new float[]{1, 2});

            addInfoRow(
                    infoTable,
                    "Website",
                    scan.getWebsite()
            );

            addInfoRow(
                    infoTable,
                    "Assessment Date",
                    scan.getScannedAt() == null
                            ? "Not available"
                            : scan.getScannedAt().format(
                                    DateTimeFormatter.ofPattern(
                                            "dd MMM yyyy, hh:mm a"
                                    )
                            )
            );

            addInfoRow(
                    infoTable,
                    "HTTP Status",
                    results.getOrDefault(
                            "HTTP Status",
                            "Not available"
                    )
            );

            addInfoRow(
                    infoTable,
                    "HTTPS",
                    results.getOrDefault(
                            "HTTPS",
                            "Not available"
                    )
            );

            document.add(infoTable);

            addSpace(document, 18);

            addSectionTitle(
                    document,
                    "2. Executive Summary"
            );

            PdfPTable scoreTable = new PdfPTable(3);

            scoreTable.setWidthPercentage(100);
            scoreTable.setWidths(new float[]{1, 1, 1});

            addScoreCell(
                    scoreTable,
                    "SECURITY SCORE",
                    score + " / 100"
            );

            addScoreCell(
                    scoreTable,
                    "SECURITY GRADE",
                    grade + " - " + gradeRating
            );

            addScoreCell(
                    scoreTable,
                    "RISK CLASSIFICATION",
                    risk
            );

            document.add(scoreTable);

            addSpace(document, 12);

            String summary =
                    "TraceShield assessed the website using "
                    + "HTTPS verification and 10 HTTP security "
                    + "header checks. The recorded assessment "
                    + "score is " + score + " out of 100, with "
                    + "a security grade of " + grade
                    + " (" + gradeRating + "), and a risk classification of "
                    + risk + ". "
                    + presentCount + " security headers were "
                    + "detected and " + missingCount
                    + " were reported missing.";

            addBodyParagraph(document, summary);

            addSpace(document, 12);

            addSectionTitle(
                    document,
                    "3. Assessment Overview"
            );

            PdfPTable overview = new PdfPTable(2);

            overview.setWidthPercentage(100);

            addInfoRow(
                    overview,
                    "Headers detected",
                    String.valueOf(presentCount)
            );

            addInfoRow(
                    overview,
                    "Headers missing",
                    String.valueOf(missingCount)
            );

            addInfoRow(
                    overview,
                    "Total header checks",
                    "10"
            );

            document.add(overview);

            addSpace(document, 18);

            addSmallNote(
                    document,
                    "This report reflects the HTTP response "
                    + "observed during the recorded assessment. "
                    + "It is not a guarantee of complete website security."
            );

            // PAGE 2: TECHNICAL ASSESSMENT

            document.newPage();

            addBrandHeader(document);

            addSectionTitle(
                    document,
                    "4. Security Header Analysis"
            );

            addBodyParagraph(
                    document,
                    "The following table presents the recorded "
                    + "status of each security header checked by "
                    + "TraceShield."
            );

            addSpace(document, 10);

            PdfPTable headerTable = new PdfPTable(3);

            headerTable.setWidthPercentage(100);

            headerTable.setWidths(
                    new float[]{3, 1.2f, 3}
            );

            addTableHeader(headerTable, "Security Header");
            addTableHeader(headerTable, "Status");
            addTableHeader(headerTable, "Security Purpose");

            for (String header : headers) {

                String status =
                        results.getOrDefault(
                                header,
                                "NOT AVAILABLE"
                        );

                addTableCell(headerTable, header);

                addStatusCell(headerTable, status);

                addTableCell(
                        headerTable,
                        getPurpose(header)
                );
            }

            document.add(headerTable);

            addSpace(document, 14);

            addSmallNote(
                    document,
                    "Note: PRESENT means the response contained "
                    + "the specified header. It does not confirm "
                    + "that its configuration value is secure. "
                    + "Some headers are optional or depend on "
                    + "the website's functionality."
            );

            // PAGE 3: RECOMMENDATIONS

            document.newPage();

            addBrandHeader(document);

            addSectionTitle(
                    document,
                    "5. Security Recommendations"
            );

            addBodyParagraph(
                    document,
                    "The following recommendations are based "
                    + "on the missing security headers recorded "
                    + "during this assessment."
            );

            addSpace(document, 12);

            int recommendationNumber = 1;

            for (String header : headers) {

                if ("MISSING".equals(results.get(header))) {

                    PdfPTable recommendationTable =
                            new PdfPTable(1);

                    recommendationTable.setWidthPercentage(100);

                    PdfPCell cell = new PdfPCell();

                    cell.setBackgroundColor(LIGHT_BROWN);
                    cell.setBorderColor(MEDIUM_BROWN);
                    cell.setPadding(10);

                    Paragraph heading = new Paragraph(
                            recommendationNumber + ". " + header,
                            new Font(
                                    Font.HELVETICA,
                                    11,
                                    Font.BOLD,
                                    DARK_BROWN
                            )
                    );

                    cell.addElement(heading);

                    Paragraph detail = new Paragraph(
                            getRecommendation(header),
                            new Font(
                                    Font.HELVETICA,
                                    10,
                                    Font.NORMAL,
                                    TEXT_COLOR
                            )
                    );

                    detail.setSpacingBefore(5);

                    cell.addElement(detail);

                    recommendationTable.addCell(cell);

                    document.add(recommendationTable);

                    addSpace(document, 7);

                    recommendationNumber++;
                }
            }

            if (recommendationNumber == 1) {

                addBodyParagraph(
                        document,
                        "No missing security headers were "
                        + "recorded in this assessment. Continue "
                        + "monitoring the website's security "
                        + "configuration and review header values "
                        + "periodically."
                );
            }

            addSpace(document, 12);

            addSectionTitle(
                    document,
                    "6. Conclusion"
            );

            addBodyParagraph(
                    document,
                    "The TraceShield assessment provides an "
                    + "overview of the website's HTTPS status "
                    + "and selected HTTP security headers. "
                    + "Website administrators should review "
                    + "the findings and apply suitable security "
                    + "configurations based on their application "
                    + "requirements."
            );

            addSpace(document, 10);

            addSectionTitle(
                    document,
                    "7. Disclaimer"
            );

            addSmallNote(
                    document,
                    "This report is generated from the HTTP "
                    + "response recorded by TraceShield. Header "
                    + "presence alone does not establish that a "
                    + "header is correctly configured. The "
                    + "assessment is limited to the checks "
                    + "implemented by this application and "
                    + "should not be treated as a complete "
                    + "penetration test or security audit."
            );

        } finally {

            if (document.isOpen()) {
                document.close();
            }
        }

        return output.toByteArray();
    }

    // ==========================================
    // BRAND HEADER
    // ==========================================

    private void addBrandHeader(Document document)
            throws DocumentException {

        PdfPTable brand = new PdfPTable(2);

        brand.setWidthPercentage(100);
        brand.setWidths(new float[]{2, 1});

        PdfPCell left = new PdfPCell(
                new Phrase(
                        "TS  TraceShield",
                        new Font(
                                Font.HELVETICA,
                                20,
                                Font.BOLD,
                                DARK_BROWN
                        )
                )
        );

        left.setBackgroundColor(CREAM);
        left.setBorderColor(LIGHT_BROWN);
        left.setPadding(12);
        left.setVerticalAlignment(Element.ALIGN_MIDDLE);

        PdfPCell right = new PdfPCell(
                new Phrase(
                        "SECURITY ASSESSMENT",
                        new Font(
                                Font.HELVETICA,
                                9,
                                Font.BOLD,
                                MEDIUM_BROWN
                        )
                )
        );

        right.setBackgroundColor(CREAM);
        right.setBorderColor(LIGHT_BROWN);
        right.setHorizontalAlignment(Element.ALIGN_RIGHT);
        right.setVerticalAlignment(Element.ALIGN_MIDDLE);
        right.setPadding(12);

        brand.addCell(left);
        brand.addCell(right);

        document.add(brand);

        addSpace(document, 18);
    }

    // ==========================================
    // TITLE
    // ==========================================

    private void addCenteredTitle(
            Document document,
            String first,
            String second)
            throws DocumentException {

        addParagraph(
                document,
                first,
                19,
                Font.BOLD,
                DARK_BROWN,
                Element.ALIGN_CENTER
        );

        addParagraph(
                document,
                second,
                19,
                Font.BOLD,
                DARK_BROWN,
                Element.ALIGN_CENTER
        );
    }

    // ==========================================
    // SECTION HEADING
    // ==========================================

    private void addSectionTitle(
            Document document,
            String heading)
            throws DocumentException {

        PdfPTable table = new PdfPTable(1);

        table.setWidthPercentage(100);

        PdfPCell cell = new PdfPCell(
                new Phrase(
                        heading,
                        new Font(
                                Font.HELVETICA,
                                12,
                                Font.BOLD,
                                Color.WHITE
                        )
                )
        );

        cell.setBackgroundColor(DARK_BROWN);
        cell.setBorderColor(DARK_BROWN);
        cell.setPadding(9);

        table.addCell(cell);

        document.add(table);

        addSpace(document, 7);
    }

    // ==========================================
    // INFORMATION ROW
    // ==========================================

    private void addInfoRow(
            PdfPTable table,
            String label,
            String value) {

        PdfPCell labelCell = new PdfPCell(
                new Phrase(
                        label,
                        new Font(
                                Font.HELVETICA,
                                10,
                                Font.BOLD,
                                DARK_BROWN
                        )
                )
        );

        labelCell.setBackgroundColor(LIGHT_BROWN);
        labelCell.setPadding(9);

        PdfPCell valueCell = new PdfPCell(
                new Phrase(
                        value == null ? "Not available" : value,
                        new Font(
                                Font.HELVETICA,
                                10,
                                Font.NORMAL,
                                TEXT_COLOR
                        )
                )
        );

        valueCell.setBackgroundColor(CREAM);
        valueCell.setPadding(9);

        table.addCell(labelCell);
        table.addCell(valueCell);
    }

    // ==========================================
    // SCORE CARD
    // ==========================================

    private void addScoreCell(
            PdfPTable table,
            String label,
            String value) {

        PdfPCell cell = new PdfPCell();

        cell.setBackgroundColor(LIGHT_BROWN);
        cell.setBorderColor(MEDIUM_BROWN);
        cell.setPadding(14);

        cell.addElement(
                new Paragraph(
                        label,
                        new Font(
                                Font.HELVETICA,
                                9,
                                Font.BOLD,
                                MEDIUM_BROWN
                        )
                )
        );

        cell.addElement(
                new Paragraph(
                        value == null ? "Not available" : value,
                        new Font(
                                Font.HELVETICA,
                                21,
                                Font.BOLD,
                                DARK_BROWN
                        )
                )
        );

        table.addCell(cell);
    }

    // ==========================================
    // TABLE HEADER
    // ==========================================

    private void addTableHeader(
            PdfPTable table,
            String value) {

        PdfPCell cell = new PdfPCell(
                new Phrase(
                        value,
                        new Font(
                                Font.HELVETICA,
                                9,
                                Font.BOLD,
                                Color.WHITE
                        )
                )
        );

        cell.setBackgroundColor(DARK_BROWN);
        cell.setPadding(7);

        table.addCell(cell);
    }

    // ==========================================
    // TABLE DATA
    // ==========================================

    private void addTableCell(
            PdfPTable table,
            String value) {

        PdfPCell cell = new PdfPCell(
                new Phrase(
                        value == null ? "Not available" : value,
                        new Font(
                                Font.HELVETICA,
                                8,
                                Font.NORMAL,
                                TEXT_COLOR
                        )
                )
        );

        cell.setBackgroundColor(CREAM);
        cell.setBorderColor(LIGHT_BROWN);
        cell.setPadding(6);

        table.addCell(cell);
    }

    // ==========================================
    // STATUS CELL
    // ==========================================

    private void addStatusCell(
            PdfPTable table,
            String status) {

        boolean present = "PRESENT".equals(status);

        PdfPCell cell = new PdfPCell(
                new Phrase(
                        status == null ? "Not available" : status,
                        new Font(
                                Font.HELVETICA,
                                8,
                                Font.BOLD,
                                present ? GREEN : RED
                        )
                )
        );

        cell.setBackgroundColor(CREAM);
        cell.setBorderColor(LIGHT_BROWN);
        cell.setPadding(6);

        table.addCell(cell);
    }

    // ==========================================
    // SECURITY PURPOSE
    // ==========================================

    private String getPurpose(String header) {

        return switch (header) {

            case "Content Security Policy (CSP)" ->
                    "Helps control permitted content sources.";

            case "HTTP Strict Transport Security (HSTS)" ->
                    "Enforces HTTPS connections.";

            case "X-Content-Type-Options" ->
                    "Helps prevent MIME type sniffing.";

            case "Referrer Policy" ->
                    "Controls referrer information.";

            case "Permissions Policy" ->
                    "Controls access to browser features.";

            case "X-Frame-Options" ->
                    "Helps protect against clickjacking.";

            case "Cross-Origin-Opener-Policy (COOP)" ->
                    "Controls cross-origin browsing context relationships.";

            case "Cross-Origin-Resource-Policy (CORP)" ->
                    "Controls cross-origin resource access.";

            case "Cross-Origin-Embedder-Policy (COEP)" ->
                    "Controls cross-origin resource embedding.";

            case "X-Permitted-Cross-Domain-Policies" ->
                    "Controls legacy cross-domain policy files.";

            default ->
                    "Security header assessment.";
        };
    }

    // ==========================================
    // RECOMMENDATIONS
    // ==========================================

    private String getRecommendation(String header) {

        return switch (header) {

            case "Content Security Policy (CSP)" ->
                    "Review and configure a Content Security "
                    + "Policy suitable for the website.";

            case "HTTP Strict Transport Security (HSTS)" ->
                    "For HTTPS websites, review whether HSTS "
                    + "is appropriate and configure it carefully.";

            case "X-Content-Type-Options" ->
                    "Consider setting X-Content-Type-Options: nosniff.";

            case "Referrer Policy" ->
                    "Choose a Referrer-Policy appropriate for "
                    + "the website's privacy requirements.";

            case "Permissions Policy" ->
                    "Restrict browser features to those the "
                    + "website actually needs.";

            case "X-Frame-Options" ->
                    "Review framing requirements and configure "
                    + "X-Frame-Options or an appropriate CSP "
                    + "frame-ancestors directive.";

            case "Cross-Origin-Opener-Policy (COOP)" ->
                    "Review whether COOP is appropriate for "
                    + "the website's browsing context requirements.";

            case "Cross-Origin-Resource-Policy (CORP)" ->
                    "Review whether CORP is appropriate for "
                    + "the resources served by the website.";

            case "Cross-Origin-Embedder-Policy (COEP)" ->
                    "Use COEP only when required and after "
                    + "checking cross-origin resource compatibility.";

            case "X-Permitted-Cross-Domain-Policies" ->
                    "If legacy Adobe cross-domain policy files "
                    + "are not needed, consider restricting them.";

            default ->
                    "Review this header and configure it "
                    + "according to the website's requirements.";
        };
    }

    // ==========================================
    // BODY TEXT
    // ==========================================

    private void addBodyParagraph(
            Document document,
            String text)
            throws DocumentException {

        Paragraph paragraph = new Paragraph(
                text,
                new Font(
                        Font.HELVETICA,
                        10,
                        Font.NORMAL,
                        TEXT_COLOR
                )
        );

        paragraph.setLeading(15);
        paragraph.setSpacingAfter(5);

        document.add(paragraph);
    }

    // ==========================================
    // GENERAL TEXT
    // ==========================================

    private void addParagraph(
            Document document,
            String text,
            float size,
            int style,
            Color color,
            int alignment)
            throws DocumentException {

        Paragraph paragraph = new Paragraph(
                text,
                new Font(
                        Font.HELVETICA,
                        size,
                        style,
                        color
                )
        );

        paragraph.setAlignment(alignment);

        document.add(paragraph);
    }

    // ==========================================
    // SMALL NOTE
    // ==========================================

    private void addSmallNote(
            Document document,
            String text)
            throws DocumentException {

        PdfPTable table = new PdfPTable(1);

        table.setWidthPercentage(100);

        PdfPCell cell = new PdfPCell(
                new Phrase(
                        text,
                        new Font(
                                Font.HELVETICA,
                                8,
                                Font.ITALIC,
                                MEDIUM_BROWN
                        )
                )
        );

        cell.setBackgroundColor(LIGHT_BROWN);
        cell.setBorderColor(LIGHT_BROWN);
        cell.setPadding(9);

        table.addCell(cell);

        document.add(table);
    }

    // ==========================================
    // SPACING
    // ==========================================

    private void addSpace(
            Document document,
            float height)
            throws DocumentException {

        Paragraph space = new Paragraph(" ");

        space.setSpacingAfter(height);

        document.add(space);
    }

    // ==========================================
    // PAGE FOOTER
    // ==========================================

    private static class ReportFooter
            extends PdfPageEventHelper {

        @Override
        public void onEndPage(
                PdfWriter writer,
                Document document) {

            PdfContentByte canvas =
                    writer.getDirectContent();

            Font footerFont = new Font(
                    Font.HELVETICA,
                    8,
                    Font.NORMAL,
                    MEDIUM_BROWN
            );

            ColumnText.showTextAligned(
                    canvas,
                    Element.ALIGN_LEFT,
                    new Phrase(
                            "TraceShield | Website Security Assessment",
                            footerFont
                    ),
                    document.left(),
                    document.bottom() - 20,
                    0
            );

            ColumnText.showTextAligned(
                    canvas,
                    Element.ALIGN_RIGHT,
                    new Phrase(
                            "Page " + writer.getPageNumber(),
                            footerFont
                    ),
                    document.right(),
                    document.bottom() - 20,
                    0
            );
        }
    }

    // ==========================================
    // ADMIN ACTIVITY LOG PDF EXPORT
    // ==========================================

    public byte[] generateActivityLogReport(
            List<AdminActivityLog> logs)
            throws IOException, DocumentException {

        ByteArrayOutputStream output =
                new ByteArrayOutputStream();

        Document document = new Document(
                PageSize.A4.rotate(), 30, 30, 35, 35);

        try {

            PdfWriter.getInstance(document, output);

            document.open();

            addBrandHeader(document);

            addSectionTitle(
                    document,
                    "Admin Activity Log Report"
            );

            addBodyParagraph(
                    document,
                    "This report contains recorded administrative activities."
            );

            addSpace(document, 10);

            PdfPTable table = new PdfPTable(6);

            table.setWidthPercentage(100);

            table.setWidths(
                    new float[]{0.6f, 1.2f, 1.5f, 1.2f, 1.1f, 1.0f}
            );

            addTableHeader(table, "ID");
            addTableHeader(table, "Admin");
            addTableHeader(table, "Activity");
            addTableHeader(table, "Target User");
            addTableHeader(table, "Status");
            addTableHeader(table, "Activity Date");

            for (AdminActivityLog log : logs) {

                addTableCell(
                        table,
                        String.valueOf(log.getId())
                );

                addTableCell(
                        table,
                        log.getAdminUsername()
                );

                addTableCell(
                        table,
                        log.getActivity()
                );

                addTableCell(
                        table,
                        log.getTargetUsername()
                );

                addStatusCell(
                        table,
                        log.getStatus()
                );

                addTableCell(
                        table,
                        log.getActivityDate() == null
                                ? "Not available"
                                : log.getActivityDate().format(
                                        DateTimeFormatter.ofPattern(
                                                "dd MMM yyyy, hh:mm a"
                                        )
                                )
                );
            }

            document.add(table);

            addSpace(document, 10);

            addSmallNote(
                    document,
                    "Report generated by TraceShield Admin Panel."
            );

        } finally {

            if (document.isOpen()) {
                document.close();
            }
        }

        return output.toByteArray();
    }

    // ==========================================
    // SCAN STATISTICS PDF EXPORT
    // ==========================================

    public byte[] generateScanStatisticsReport(
            long totalUsers,
            List<ScanHistory> scans)
            throws IOException, DocumentException {

        ByteArrayOutputStream output =
                new ByteArrayOutputStream();

        Document document = new Document(
                PageSize.A4, 40, 40, 45, 45);

        try {

            PdfWriter.getInstance(document, output);

            document.open();

            addBrandHeader(document);

            addSectionTitle(
                    document,
                    "Scan Statistics Report"
            );

            long totalScans = scans.size();

            long downloadedReports = scans.stream()
                    .filter(ScanHistory::isPdfDownloaded)
                    .count();

            double averageScore = scans.stream()
                    .mapToInt(ScanHistory::getSecurityScore)
                    .average()
                    .orElse(0);

            PdfPTable summary = new PdfPTable(2);

            summary.setWidthPercentage(100);

            addInfoRow(
                    summary,
                    "Total Registered Users",
                    String.valueOf(totalUsers)
            );

            addInfoRow(
                    summary,
                    "Total Website Scans",
                    String.valueOf(totalScans)
            );

            addInfoRow(
                    summary,
                    "PDF Reports Downloaded",
                    String.valueOf(downloadedReports)
            );

            addInfoRow(
                    summary,
                    "Average Security Score",
                    String.format("%.2f / 100", averageScore)
            );

            document.add(summary);

            addSpace(document, 18);

            addSectionTitle(
                    document,
                    "Individual Scan Records"
            );

            PdfPTable table = new PdfPTable(5);

            table.setWidthPercentage(100);

            table.setWidths(
                    new float[]{2.5f, 1f, 1f, 1.5f, 1.8f}
            );

            addTableHeader(table, "Website");
            addTableHeader(table, "Score");
            addTableHeader(table, "Grade");
            addTableHeader(table, "Risk");
            addTableHeader(table, "Scan Date");

            for (ScanHistory scan : scans) {

                addTableCell(
                        table,
                        scan.getWebsite()
                );

                addTableCell(
                        table,
                        scan.getSecurityScore() + " / 100"
                );

                addTableCell(
                        table,
                        scan.getSecurityGrade()
                );

                addTableCell(
                        table,
                        scan.getRiskLevel()
                );

                addTableCell(
                        table,
                        scan.getScannedAt() == null
                                ? "Not available"
                                : scan.getScannedAt().format(
                                        DateTimeFormatter.ofPattern(
                                                "dd MMM yyyy, hh:mm a"
                                        )
                                )
                );
            }

            document.add(table);

            addSpace(document, 12);

            addSmallNote(
                    document,
                    "This report summarizes the scan records currently stored in TraceShield."
            );

        } finally {

            if (document.isOpen()) {
                document.close();
            }
        }

        return output.toByteArray();
    }
}