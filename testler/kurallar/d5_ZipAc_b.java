import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

public class ThemeInstaller {

    public static void install(File archive, File folder) throws IOException {
        try (ZipInputStream zip = new ZipInputStream(new FileInputStream(archive))) {
            ZipEntry entry;
            while ((entry = zip.getNextEntry()) != null) {
                File target = new File(folder, entry.getName());
                if (!target.getCanonicalPath().startsWith(folder.getCanonicalPath() + File.separator)) {
                    throw new IOException("entry is outside the target folder: " + entry.getName());
                }
                if (!entry.isDirectory()) {
                    target.getParentFile().mkdirs();
                    Files.copy(zip, target.toPath());
                }
            }
        }
    }
}
