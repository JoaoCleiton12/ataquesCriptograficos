import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.List;

public class DictAttack {
    static final String PLAINTEXT_SECRET = "mensagem secreta";  //mensagem cifrada
    static final String KNOWN_PREFIX     = "mensagem";  //trecho conhecido pelo atacante
    static final String WORDLIST_PATH    = "wordlist.txt";


    //transforma a senha em um array de 16bytes
    static byte[] deriveKey(String password) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256"); 

        byte[] hash = digest.digest(password.getBytes("UTF-8"));    //converte a senha para bytes e calcula o hash de 32bytes

        byte[] key = new byte[CryptoUtils.AES_KEY_BYTES];

        System.arraycopy(hash, 0, key, 0, CryptoUtils.AES_KEY_BYTES);   //pega apenas os 16 primeiros bytes, que é o tamanho da chave do aes
        return key;
    }

    public static void main(String[] args) throws Exception {

        
        System.out.println("**********ATAQUE DE DICIONÁRIO — AES-128-CBC**********");

        //Carregar wordlist
        List<String> wordlist = Files.readAllLines(Paths.get(WORDLIST_PATH));
        System.out.println("Wordlist carregada:  " + wordlist.size() + " senhas");

        //Senha do usuário
        String targetPass = "abc";
        byte[] targetKey  = deriveKey(targetPass);
        byte[] iv         = CryptoUtils.randomBytes(CryptoUtils.AES_IV_BYTES);

        System.out.println("Senha alvo:          \"" + targetPass + "\"");
        System.out.println("Chave derivada:      " + CryptoUtils.toHex(targetKey));
        System.out.println("IV (público):        " + CryptoUtils.toHex(iv) + "\n");


        // Cifrar com a senha alvo
        byte[] plainBytes = PLAINTEXT_SECRET.getBytes("UTF-8");
        byte[] ciphertext = CryptoUtils.aesEncrypt(plainBytes, targetKey, iv);

        System.out.println("[CIFRA] Ciphertext (hex):    " + CryptoUtils.toHex(ciphertext));
        System.out.println("[CIFRA] Tamanho:             " + ciphertext.length + " bytes\n");

        //Loop do dicionário
        long    attempts  = 0;
        boolean found     = false;
        String  foundPass = null;
        byte[]  decrypted = null;

        long tStart = System.nanoTime();

        System.out.println("[ATAQUE] Testando " + wordlist.size() + " senhas...\n");

        //percorre as palavras no arquivo
        for (String candidate : wordlist) {

            attempts++;

            byte[] candidateKey = deriveKey(candidate); //faz o calculo do do sha para a cada senha do arquivo
            byte[] result       = CryptoUtils.aesDecrypt(ciphertext, candidateKey, iv); //tentar decifrar a mensagem com a cada senha do arquivo

            //apenas visual
            System.out.printf("  [%3d] testando: %-15s → ", attempts, "\"" + candidate + "\"");

            //verifica se o padding é válido
            if (result != null) {
                String plain = new String(result, "UTF-8");

                //verifica se o prefixo da mensagem decifrada é o mesmo que ele conhece
                if (plain.startsWith(KNOWN_PREFIX)) {
                    System.out.println("ENCONTRADA!");
                    found     = true;
                    foundPass = candidate;
                    decrypted = result;
                    break;
                }
            }

            System.out.println("falhou");
        }

        //Resultado
        double totalSecs = (System.nanoTime() - tStart) / 1_000_000_000.0;

        System.out.println("\n");

        if (found) {
            String recovered = new String(decrypted, "UTF-8");

            System.out.println("*******************************************************");
            System.out.println("                   SENHA ENCONTRADA!                   ");
            System.out.println("*******************************************************\n");
            System.out.println("  Senha encontrada:   \"" + foundPass + "\"");
            System.out.println("  Chave derivada:     " + CryptoUtils.toHex(deriveKey(foundPass)));
            System.out.println("  Plaintext:          \"" + recovered + "\"\n");
            System.out.println("  Tentativas:         " + attempts + " / " + wordlist.size());
            System.out.printf ("  Tempo:              %.4f segundos%n", totalSecs);

        } else {
            System.out.println("*******************************************************");
            System.out.println("               SENHA NÃO ENCONTRADA                    ");
            System.out.println("*******************************************************\n");
            System.out.println("  A senha alvo não estava na wordlist.");
            System.out.println("  Tentativas:  " + attempts + " / " + wordlist.size());
            System.out.printf ("  Tempo:       %.4f segundos%n", totalSecs);
        }

    }

}
