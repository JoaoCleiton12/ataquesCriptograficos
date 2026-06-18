import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

public class FreqAttack {
    
    static final String ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";

    //frquencia que cada letar aparece nas palavras em portugues-br
    //levantamento feito peça UFRJ 
    // Dados gerados pela ferramenta "Frequência NumaBoa v1.1"
    // a partir da análise de livros de literatura brasileira.
    static final double[] PT_FREQ = {
        14.63, 1.04, 3.88, 4.99, 12.57, 1.02, 1.30, 1.28,
        6.18,  0.40, 0.02, 2.78, 4.74,  5.05, 10.73, 2.52,
        1.20,  6.53, 7.81, 4.34, 4.63,  1.67, 0.01, 0.21,
        0.01,  0.47
    };

   /*
    A = 14.63    B = 1.04     C = 3.88     D = 4.99     E = 12.57
    F = 1.02     G = 1.30     H = 1.28     I = 6.18     J = 0.40
    K = 0.02     L = 2.78     M = 4.74     N = 5.05     O = 10.73
    P = 2.52     Q = 1.20     R = 6.53     S = 7.81     T = 4.34
    U = 4.63     V = 1.67     W = 0.01     X = 0.21     Y = 0.01
    Z = 0.47
    */

    //gera o alfabeto embaralhado de maneira aleatória
    static String generateKey() {
        List<Character> letters = new ArrayList<>();
        for (char c : ALPHABET.toCharArray())
            letters.add(c);

        Collections.shuffle(letters);

        StringBuilder key = new StringBuilder();
        for (char c : letters)
            key.append(c);

        return key.toString();
    }   

    //faz a troca dos caracteres do texto original pelo texto embaralhado correspondente
    static String encrypt(String plaintext, String key) {
        StringBuilder ciphertext = new StringBuilder();

        //converte para maiusculo
        for (char c : plaintext.toUpperCase().toCharArray()) {
            int index = ALPHABET.indexOf(c);    //pega posição da letra do alfabeto normal
            if (index >= 0)
                ciphertext.append(key.charAt(index));   //pega posição da letra do alfabeto embaralhado
            else
                ciphertext.append(c);   //pula , . ou espaço
        }

        return ciphertext.toString();
    }

    //inverso da outra
    static String decrypt(String ciphertext, String key) {
        StringBuilder plaintext = new StringBuilder();

        for (char c : ciphertext.toCharArray()) {
            int index = key.indexOf(c);
            if (index >= 0)
                plaintext.append(ALPHABET.charAt(index));
            else
                plaintext.append(c);
        }

        return plaintext.toString();
    }

    //conta quantas vezes cada letra aparece
    static double[] analyzeFrequency(String text) {
        int[] counts = new int[26];
        int totalLetters = 0;

        //percorre o texto, incrementando a frequencia de cada letra que aparece no texto
        for (char c : text.toUpperCase().toCharArray()) {
            int index = ALPHABET.indexOf(c);
            if (index >= 0) {
                counts[index]++;
                totalLetters++;
            }
        }

        //realiza o calculo da porcentagem de cada letra
        double[] freq = new double[26];
        for (int i = 0; i < 26; i++)
            freq[i] = (totalLetters > 0) ? (counts[i] * 100.0 / totalLetters) : 0;

        return freq;
    }


    static String breakCipher(String ciphertext) {

        //Analisa a frequência de cada letra
        double[] cipherFreq = analyzeFrequency(ciphertext);

        //Cria duas listar das letras 
        // uma ordenados por frequência (maior - menor)
        Integer[] cipherOrder = new Integer[26];
        Integer[] portugueseOrder = new Integer[26];
        for (int i = 0; i < 26; i++) {
            cipherOrder[i] = i;
            portugueseOrder[i] = i;
        }

        Arrays.sort(cipherOrder, (a, b) -> Double.compare(cipherFreq[b], cipherFreq[a]));
        Arrays.sort(portugueseOrder, (a, b) -> Double.compare(PT_FREQ[b], PT_FREQ[a]));

        // Monta o mapa de substituição
        //    a letra mais frequente do ciphertext - letra mais frequente do português
        char[] guessedKey = new char[26];
        for (int i = 0; i < 26; i++) {
            char cipherLetter = ALPHABET.charAt(cipherOrder[i]);
            char guessLetter  = ALPHABET.charAt(portugueseOrder[i]);
            guessedKey[cipherOrder[i]] = guessLetter;
        }

        // Aplica o mapa de substituição no ciphertext
        StringBuilder guess = new StringBuilder();
        for (char c : ciphertext.toCharArray()) {
            int index = ALPHABET.indexOf(c);
            if (index >= 0)
                guess.append(guessedKey[index]);
            else
                guess.append(c);
        }

        return guess.toString();
    }


    public static void main(String[] args) {

        System.out.println("\n******************************************************");
        System.out.println("            ATAQUE DE ANÁLISE DE FREQUÊNCIA             ");
        System.out.println("******************************************************\n");

        // Texto original
        String plaintext = "O ataque de analise de frequencia explora o fato de que " +
                            "cada letra do idioma portugues aparece com uma frequencia " +
                            "estatistica previsivel em qualquer texto suficientemente " +
                            "longo. A letra mais comum do nosso idioma e a letra A, " +
                            "seguida da letra E e da letra O. Quando uma cifra de " +
                            "substituicao simples e usada, essas frequencias se mantem " +
                            "inalteradas no texto cifrado, permitindo que um atacante " +
                            "quebre a cifra apenas observando estatisticas, sem nunca " +
                            "conhecer a chave secreta utilizada na cifragem original.";

        String key = generateKey();
        String ciphertext = encrypt(plaintext, key);

        System.out.println("Chave (alfabeto embaralhado):");
        System.out.println("        " + ALPHABET);
        System.out.println("        " + key + "\n");

        System.out.println("Texto original (primeiros 80 caracteres):");
        System.out.println("        " + plaintext.substring(0, 80) + "...\n");

        System.out.println("Texto cifrado (primeiros 80 caracteres):");
        System.out.println("        " + ciphertext.substring(0, 80) + "...\n");


        // Análise de frequência do ciphertext 
        System.out.println("*****ANÁLISE DE FREQUÊNCIA*****\n");

        double[] cipherFreq = analyzeFrequency(ciphertext);

        System.out.println("  Letra | Freq. no ciphertext  | Freq. esperada");
        System.out.println("  ------|----------------------|------------------------");

        // Ordena as letras do ciphertext da mais frequente para a menos
        Integer[] order = new Integer[26];
        for (int i = 0; i < 26; i++) order[i] = i;
        Arrays.sort(order, (a, b) -> Double.compare(cipherFreq[b], cipherFreq[a]));

        for (int i = 0; i < 10; i++) {
            int idx = order[i];
            System.out.printf("    %c   |       %5.2f%%        |     (referência varia)%n",
                    ALPHABET.charAt(idx), cipherFreq[idx]);
        }

        System.out.println("\n*****QUEBRANDO A CIFRA*****\n");

        String broken = breakCipher(ciphertext);

        System.out.println("[ATAQUE] Texto decifrado pela análise de frequência:");
        System.out.println("         " + broken.substring(0, 80) + "...\n");


        //Comparação e precisão do ataque 
        System.out.println("*****RESULTADO FINAL*****\n");

        String plainUpper = plaintext.toUpperCase();
        int correctChars = 0;
        int totalChars   = 0;


        //percorre o texto original e o texto que o ataque decifrou 
        // posição por posição, e conta quantas letras coincidem.
        for (int i = 0; i < plainUpper.length(); i++) {
            char original = plainUpper.charAt(i);
            if (ALPHABET.indexOf(original) >= 0) {
                totalChars++;
                if (broken.charAt(i) == original)
                    correctChars++;
            }
        }

        double accuracy = (totalChars > 0) ? (correctChars * 100.0 / totalChars) : 0;

        System.out.println("  Texto original:");
        System.out.println("  " + plaintext + "\n");
        System.out.println("  Texto decifrado pelo ataque:");
        System.out.println("  " + broken + "\n");

        System.out.println("*********************************************************");
        System.out.printf ("  PRECISÃO DO ATAQUE: %.1f%% das letras corretas%n", accuracy);
        System.out.println("  (" + correctChars + " de " + totalChars + " caracteres)");


    }
}
