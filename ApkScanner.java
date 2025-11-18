// (Full scanner — same version I gave earlier)
import java.io.*;
import java.util.*;
import java.util.regex.*;

public class ApkScanner {
    static final String OUTPUT_DIR = "output";

    public static void main(String[] args) {
        File manifest = new File(OUTPUT_DIR + File.separator + "AndroidManifest.xml");
        if (!manifest.exists()) {
            System.out.println("❌ output/AndroidManifest.xml not found. Decompile first with apktool.");
            return;
        }

        try {
            List<String> manifestLines = readAllLines(manifest);
            scanManifest(manifestLines);

            File strings = new File(OUTPUT_DIR + File.separator + "res" + File.separator + "values" + File.separator + "strings.xml");
            if (strings.exists()) {
                List<String> stringLines = readAllLines(strings);
                scanForSecrets(stringLines, "strings.xml");
            } else {
                System.out.println("\nℹ️  strings.xml not found (skipping strings scan).");
            }

            scanSmali(new File(OUTPUT_DIR + File.separator + "smali"));
            System.out.println("\n✅ Scan finished.");
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    static List<String> readAllLines(File f) throws IOException {
        BufferedReader br = new BufferedReader(new InputStreamReader(new FileInputStream(f), "UTF-8"));
        List<String> lines = new ArrayList<>();
        String line;
        while ((line = br.readLine()) != null) lines.add(line);
        br.close();
        return lines;
    }

    static void scanManifest(List<String> lines) {
        System.out.println("🔍 Scanning AndroidManifest.xml ...\n");
        boolean debuggable = false, allowBackup = false;
        Set<String> permissions = new TreeSet<>();
        for (String l : lines) {
            if (l.contains("android:debuggable=\"true\"")) debuggable = true;
            if (l.contains("android:allowBackup=\"true\"")) allowBackup = true;
            if (l.contains("<uses-permission")) {
                String perm = extractAttribute(l, "android:name");
                if (perm != null) permissions.add(perm);
            }
            if (l.contains("android:exported=\"true\"") && (l.contains("<activity") || l.contains("<service") || l.contains("<receiver"))) {
                System.out.println("⚠️  Exported component (potentially exposed): " + l.trim());
            }
        }

        permissions.forEach(p -> System.out.println("Permission: " + p));

        System.out.println("\n=== Manifest Findings ===");
        if (debuggable) System.out.println("⚠️  App is debuggable (android:debuggable=\"true\")");
        if (allowBackup) System.out.println("⚠️  allowBackup is enabled (android:allowBackup=\"true\")");
        if (!debuggable && !allowBackup && permissions.isEmpty()) System.out.println("No obvious manifest issues found.");
    }

    static String extractAttribute(String line, String attr) {
        Pattern p = Pattern.compile(attr + "\\s*=\\s*\"([^\"]+)\"");
        Matcher m = p.matcher(line);
        if (m.find()) return m.group(1);
        return null;
    }

    static void scanForSecrets(List<String> lines, String filename) {
        System.out.println("\n🔎 Scanning " + filename + " for possible secrets...");
        Pattern keyPattern = Pattern.compile("(?i)(api[_-]?key|secret|token|password|client_secret|bearer)\\W*[:=\\\"]?\\W*([A-Za-z0-9\\-_]{8,})");
        Pattern urlPattern = Pattern.compile("https?://[\\w\\-\\.\\/:\\?=&#%]+");

        for (String l : lines) {
            Matcher m = keyPattern.matcher(l);
            if (m.find()) {
                System.out.println("⚠️  Possible secret in " + filename + ": " + l.trim());
            }
            Matcher u = urlPattern.matcher(l);
            if (u.find()) {
                System.out.println("ℹ️  URL found in " + filename + ": " + u.group());
            }
        }
    }

    static void scanSmali(File smaliDir) throws IOException {
        if (!smaliDir.exists()) {
            System.out.println("\nℹ️  No smali folder found (skipping smali scan).");
            return;
        }
        System.out.println("\n🔎 Scanning smali files for http and literal tokens...");
        Pattern httpP = Pattern.compile("http://");
        Pattern keyP = Pattern.compile("(?i)(api[_-]?key|secret|token|password|client_secret)");

        List<File> files = listFilesRecursively(smaliDir);
        for (File f : files) {
            if (!f.getName().endsWith(".smali")) continue;
            BufferedReader br = new BufferedReader(new InputStreamReader(new FileInputStream(f), "UTF-8"));
            String line;
            int ln = 0;
            while ((line = br.readLine()) != null) {
                ln++;
                if (httpP.matcher(line).find()) {
                    System.out.println("⚠️  Plain HTTP in " + f.getPath() + " line " + ln);
                }
                if (keyP.matcher(line).find()) {
                    System.out.println("⚠️  Possible key/token mention in " + f.getPath() + " line " + ln);
                }
            }
            br.close();
        }
    }

    static List<File> listFilesRecursively(File dir) {
        List<File> out = new ArrayList<>();
        File[] children = dir.listFiles();
        if (children == null) return out;
        for (File c : children) {
            if (c.isDirectory()) out.addAll(listFilesRecursively(c));
            else out.add(c);
        }
        return out;
    }
}
