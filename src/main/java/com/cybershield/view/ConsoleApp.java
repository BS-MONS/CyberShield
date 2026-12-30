package com.cybershield.view;

import com.cybershield.controller.ConsoleController;
import com.cybershield.service.CyberShieldService;

import java.util.Scanner;

public class ConsoleApp {

    public static void main(String[] args) {
        CyberShieldService service = new CyberShieldService();
        Runtime.getRuntime().addShutdownHook(new Thread(service::shutdown, "CyberShield-ShutdownHook"));

        try (Scanner scanner = new Scanner(System.in)) {
            ConsoleController controller = new ConsoleController(service, scanner);
            controller.printBanner();

            boolean running = true;
            while (running) {
                controller.printMenu();
                if (!scanner.hasNextLine()) {
                    break;
                }
                String input = scanner.nextLine().trim();
                switch (input) {
                    case "1" -> controller.showOverview();
                    case "2" -> controller.handleSimulationControls();
                    case "3" -> controller.showLiveMonitor();
                    case "4" -> controller.handleThreatManagement();
                    case "5" -> controller.showThreadMonitorAndBenchmark();
                    case "6" -> controller.showAnalytics();
                    case "7" -> controller.handleCsvExport();
                    case "8" -> controller.handleSettings();
                    case "9" -> controller.liveWatch();
                    case "0" -> running = false;
                    default -> System.out.println("Unknown option: " + input);
                }
            }
        } finally {
            System.out.println("Shutting down CyberShield threads gracefully...");
            service.shutdown();
            System.out.println("CyberShield terminated.");
        }
    }
}
