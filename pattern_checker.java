import java.util.regex.Pattern;
import java.util.regex.Matcher;
import java.util.ArrayList;

public class pattern_checker {

    public static void main(String[] args) {

        if (args.length == 0) {
            System.out.println("");
            return;
        }

        String payload = args[0];
        ArrayList<String> detected = new ArrayList<>();

        // Patterns
        Pattern sql = Pattern.compile("(?i)(SELECT|INSERT|UPDATE|DELETE|DROP)");
        Pattern xss = Pattern.compile("(?i)(<script>|javascript:|onerror=|onload=)");
        Pattern cmd = Pattern.compile("(;|\\|\\||&&|\\$\\()");
        Pattern traversal = Pattern.compile("(\\.\\./|\\.\\\\)");

        if (sql.matcher(payload).find()) detected.add("sql_injection");
        if (xss.matcher(payload).find()) detected.add("xss");
        if (cmd.matcher(payload).find()) detected.add("command_injection");
        if (traversal.matcher(payload).find()) detected.add("path_traversal");

        System.out.println(String.join(",", detected));
    }
}