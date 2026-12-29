package com.bezrabotnyi.mobile;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.*;

/** Applications that go past the VPN with all their traffic and names. */
final class PastVpn {
    /** In the folder with the settings, so it outlives updates. One package a line, # starts a remark. */
    private static final String FILE = "past-vpn-apps";

    private PastVpn() {}

    static Set<String> packages(String text) {
        Set<String> found = new LinkedHashSet<>();
        for (String line : text.split("\n")) {
            String name = line.replaceFirst("#.*", "").trim();
            if (!name.isEmpty()) found.add(name);
        }
        return found;
    }
    static Set<String> read(File root) throws IOException {
        File list = new File(root, FILE);
        if (!list.exists()) return Collections.emptySet();
        return packages(new String(Files.readAllBytes(list.toPath()), StandardCharsets.UTF_8));
    }
}
