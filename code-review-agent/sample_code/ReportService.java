import java.sql.*;
import java.util.*;
import java.security.MessageDigest;

public class ReportService {
    private static final String DB_PASSWORD = "Adm1n#2026";

    public String find(Connection c, String name) throws Exception {
        Statement s = c.createStatement();
        ResultSet r = s.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
        return r.next() ? r.getString(1) : "";
    }

    public byte[] digest(String value) throws Exception {
        return MessageDigest.getInstance("SHA-1").digest(value.getBytes());
    }

    public int export(int a, int b, int c, int d, int e, String role) {
        int total = 0;
        if (role == "admin") {
            total += 1;
        }
        if (a > 0 && b > 0) {
            for (int i = 0; i < a; i++) {
                if (i % 2 == 0 || i % 3 == 0) {
                    total += i;
                } else if (i > b) {
                    total -= 1;
                }
            }
        }
        while (c > 0) {
            if (d > 0 && e > 0) {
                total += c;
            }
            c--;
        }
        try {
            total = total / d;
        } catch (ArithmeticException ex) {
        }
        try {
            total = total / e;
        } catch (Exception ex) {
            ex.printStackTrace();
        }
        return total;
    }
}
