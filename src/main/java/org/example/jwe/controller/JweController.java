package org.example.jwe.controller;



import org.example.jwe.service.JweService;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/jwe")
public class JweController {

    private final JweService jweService;

    public JweController(JweService jweService) {
        this.jweService = jweService;
    }

    @PostMapping("/encrypt/rsa-oaep-256")
    public String encryptRsaOaep256(@RequestBody String message) throws Exception {
        return jweService.encryptRsaOaep256(message);
    }

    @PostMapping("/decrypt/rsa-oaep-256")
    public String decryptRsaOaep256(@RequestBody String jwe) throws Exception {
        return jweService.decryptRsaOaep256(jwe);
    }

    @PostMapping("/encrypt/rsa-oaep")
    public String encryptRsaOaepLegacy(@RequestBody String message) throws Exception {
        return jweService.encryptRsaOaepLegacy(message);
    }

    @PostMapping("/decrypt/rsa-oaep")
    public String decryptRsaOaepLegacy(@RequestBody String jwe) throws Exception {
        return jweService.decryptRsaOaepLegacy(jwe);
    }

    @PostMapping("/encrypt/dir")
    public String encryptDirect(@RequestBody String message) throws Exception {
        return jweService.encryptDirectA256GCM(message);
    }

    @PostMapping("/decrypt/dir")
    public String decryptDirect(@RequestBody String jwe) throws Exception {
        return jweService.decryptDirectA256GCM(jwe);
    }
}

