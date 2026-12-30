package com.cybershield.analytics;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentSkipListMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

public class MapsBenchmarkService {

    public record MapBenchmarkEntry(
            String mapType,
            double insertMs,
            double lookupMs,
            double concurrentAccessMs,
            int finalSize,
            String recommendedUseCase
    ) {
    }

    public List<MapBenchmarkEntry> runMapComparison(int itemCount) {
        int n = Math.max(1_000, Math.min(200_000, itemCount));
        List<String> keys = new ArrayList<>(n);
        for (int i = 0; i < n; i++) {
            keys.add("172.16." + ((i / 250) % 250) + "." + (i % 250));
        }

        List<MapBenchmarkEntry> results = new ArrayList<>();
        results.add(benchmarkMap("HashMap (Synchronized)", Collections.synchronizedMap(new HashMap<>()), keys,
                "Fast O(1) single-threaded config/lookup"));
        results.add(benchmarkMap("ConcurrentHashMap", new ConcurrentHashMap<>(), keys,
                "Shared multi-threaded IP & device profiles"));
        results.add(benchmarkMap("TreeMap (Synchronized)", Collections.synchronizedMap(new TreeMap<>()), keys,
                "Sorted chronological event history"));
        results.add(benchmarkMap("LinkedHashMap (Synchronized)", Collections.synchronizedMap(new LinkedHashMap<>()), keys,
                "Ordered Top-N suspicious IP rankings"));
        results.add(benchmarkMap("ConcurrentSkipListMap", new ConcurrentSkipListMap<>(), keys,
                "Concurrent sorted timeline indexing"));
        return results;
    }

    private MapBenchmarkEntry benchmarkMap(String name, Map<String, Integer> map, List<String> keys, String useCase) {
        long t0 = System.nanoTime();
        for (int i = 0; i < keys.size(); i++) {
            map.put(keys.get(i), i);
        }
        long t1 = System.nanoTime();

        long sum = 0;
        for (String k : keys) {
            Integer v = map.get(k);
            if (v != null) sum += v;
        }
        if (sum < 0) throw new IllegalStateException();
        long t2 = System.nanoTime();

        map.clear();
        int threads = 4;
        int chunk = keys.size() / threads;
        long t3 = System.nanoTime();
        try (ExecutorService pool = Executors.newFixedThreadPool(threads)) {
            List<Callable<Integer>> tasks = new ArrayList<>();
            for (int t = 0; t < threads; t++) {
                int from = t * chunk;
                int to = (t == threads - 1) ? keys.size() : (t + 1) * chunk;
                tasks.add(() -> {
                    for (int i = from; i < to; i++) {
                        map.merge(keys.get(i), 1, Integer::sum);
                    }
                    return to - from;
                });
            }
            for (Future<Integer> f : pool.invokeAll(tasks)) {
                f.get();
            }
        } catch (Exception e) {
            throw new RuntimeException("Map benchmark failed for " + name, e);
        }
        long t4 = System.nanoTime();

        return new MapBenchmarkEntry(
                name,
                (t1 - t0) / 1_000_000.0,
                (t2 - t1) / 1_000_000.0,
                (t4 - t3) / 1_000_000.0,
                map.size(),
                useCase
        );
    }
}
