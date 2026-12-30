package com.cybershield.ai;

import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

public final class ModelPersistenceManager {

    private ModelPersistenceManager() {
    }

    public static void saveModels(Path path, List<AnomalyModel> models) throws IOException {
        try (ObjectOutputStream oos = new ObjectOutputStream(Files.newOutputStream(path))) {
            oos.writeObject(models);
        }
    }

    @SuppressWarnings("unchecked")
    public static List<AnomalyModel> loadModels(Path path) throws IOException, ClassNotFoundException {
        try (ObjectInputStream ois = new ObjectInputStream(Files.newInputStream(path))) {
            return (List<AnomalyModel>) ois.readObject();
        }
    }
}
