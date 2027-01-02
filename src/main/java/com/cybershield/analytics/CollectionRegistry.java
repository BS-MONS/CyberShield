package com.cybershield.analytics;

import com.cybershield.model.NetworkEvent;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * Demonstrates the Java Collections Framework from course JAVA- Chap1_List.pdf:
 * - ArrayList (ordered dynamic list, subList, indexOf, contains)
 * - HashSet (O(1) uniqueness, union via addAll, intersection via retainAll, difference via removeAll)
 * - TreeSet (Red-Black Tree — automatically sorted unique ports)
 * - HashMap (caching, occurrence counting, grouping by key)
 */
public class CollectionRegistry {

    private final ArrayList<NetworkEvent> eventHistory = new ArrayList<>();
    private final HashSet<String> uniqueSourceIps = new HashSet<>();
    private final HashSet<String> suspiciousIps = new HashSet<>();
    private final TreeSet<Integer> sortedTargetPorts = new TreeSet<>();
    private final HashMap<String, Integer> eventCountByIp = new HashMap<>();
    private final HashMap<String, ArrayList<NetworkEvent>> eventsByIp = new HashMap<>();

    public synchronized void register(NetworkEvent event) {
        if (event == null) {
            return;
        }
        // ArrayList — dynamic ordered storage
        eventHistory.add(event);

        // HashSet — O(1) duplicate-free IP tracking
        String srcIp = event.getSourceIp();
        uniqueSourceIps.add(srcIp);
        if (event.isSuspicious()) {
            suspiciousIps.add(srcIp);
        }

        // TreeSet (Red-Black Tree) — keeps targeted ports naturally sorted
        sortedTargetPorts.add(event.getPort());

        // HashMap — occurrence counting (put / get / containsKey)
        if (eventCountByIp.containsKey(srcIp)) {
            eventCountByIp.put(srcIp, eventCountByIp.get(srcIp) + 1);
        } else {
            eventCountByIp.put(srcIp, 1);
        }

        // HashMap — grouping events by key into ArrayList
        if (!eventsByIp.containsKey(srcIp)) {
            eventsByIp.put(srcIp, new ArrayList<>());
        }
        eventsByIp.get(srcIp).add(event);
    }

    public synchronized List<NetworkEvent> getRecentSlice(int maxItems) {
        int size = eventHistory.size();
        if (size == 0 || maxItems <= 0) {
            return new ArrayList<>();
        }
        int fromIndex = Math.max(0, size - maxItems);
        // Uses subList view copied into a new ArrayList snapshot
        return new ArrayList<>(eventHistory.subList(fromIndex, size));
    }

    public synchronized Set<String> computeUnion(Set<String> otherIps) {
        HashSet<String> union = new HashSet<>(uniqueSourceIps);
        union.addAll(otherIps);
        return union;
    }

    public synchronized Set<String> computeIntersectionWithSuspicious(Set<String> candidates) {
        HashSet<String> intersection = new HashSet<>(suspiciousIps);
        intersection.retainAll(candidates);
        return intersection;
    }

    public synchronized Set<String> computeCleanIps() {
        HashSet<String> clean = new HashSet<>(uniqueSourceIps);
        clean.removeAll(suspiciousIps);
        return clean;
    }

    public synchronized String formatUniqueIpsWithIterator() {
        StringBuilder sb = new StringBuilder();
        Iterator<String> it = uniqueSourceIps.iterator();
        while (it.hasNext()) {
            if (sb.length() > 0) {
                sb.append(", ");
            }
            sb.append(it.next());
        }
        return sb.toString();
    }

    public synchronized TreeSet<Integer> getSortedTargetPorts() {
        return new TreeSet<>(sortedTargetPorts);
    }

    public synchronized int getEventCountForIp(String ip) {
        return eventCountByIp.containsKey(ip) ? eventCountByIp.get(ip) : 0;
    }

    public synchronized Map<String, Integer> getEventCountSnapshot() {
        return new HashMap<>(eventCountByIp);
    }

    public synchronized int size() {
        return eventHistory.size();
    }

    public synchronized boolean isEmpty() {
        return eventHistory.isEmpty();
    }

    public synchronized void clear() {
        eventHistory.clear();
        uniqueSourceIps.clear();
        suspiciousIps.clear();
        sortedTargetPorts.clear();
        eventCountByIp.clear();
        eventsByIp.clear();
    }

    /**
     * Benchmark matching JAVA- Chap1_List.pdf p.57:
     * ArrayList.contains() O(n) vs HashSet.contains() O(1).
     */
    public record LookupBenchmark(int itemCount, double arrayListMs, double hashSetMs, int foundCount) {
    }

    public static LookupBenchmark benchmarkListVsSetContains(int itemCount, int probes) {
        ArrayList<String> list = new ArrayList<>(itemCount);
        HashSet<String> set = new HashSet<>(itemCount);
        for (int i = 0; i < itemCount; i++) {
            String ip = "192.168." + (i / 256) + "." + (i % 256);
            list.add(ip);
            set.add(ip);
        }

        int found = 0;
        long listStart = System.nanoTime();
        for (int i = 0; i < probes; i++) {
            String target = "192.168." + ((i * 7 % itemCount) / 256) + "." + ((i * 7 % itemCount) % 256);
            if (list.contains(target)) {
                found++;
            }
        }
        double listMs = (System.nanoTime() - listStart) / 1_000_000.0;

        long setStart = System.nanoTime();
        for (int i = 0; i < probes; i++) {
            String target = "192.168." + ((i * 7 % itemCount) / 256) + "." + ((i * 7 % itemCount) % 256);
            if (set.contains(target)) {
                found++;
            }
        }
        double setMs = (System.nanoTime() - setStart) / 1_000_000.0;

        return new LookupBenchmark(itemCount, listMs, setMs, found / 2);
    }
}
