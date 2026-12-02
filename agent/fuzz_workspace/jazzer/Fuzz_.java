package fuzz;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;
import java.io.ByteArrayInputStream;
import java.io.InputStream;

public class Fuzz_ {

    public static void fuzzerTestOneInput(FuzzedDataProvider data) {
        try {
             target = new ();
            byte[] b_0 = data.consumeRemainingAsBytes();
            target.(b_0);
        } catch (Exception e) {
            // Ignore benign checked parsing and I/O exceptions
            String msg = e.getMessage() != null ? e.getMessage().toLowerCase() : "";
            if (e instanceof SecurityException || msg.contains("security") || msg.contains("vulnerability")) {
                throw new RuntimeException("Security issue triggered in fuzzer", e);
            }
        }
    }
}
