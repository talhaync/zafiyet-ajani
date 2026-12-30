package com.shop.api;

import java.util.List;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/campaigns")
public class CampaignController {

    private final CampaignService campaigns;

    public CampaignController(CampaignService campaigns) {
        this.campaigns = campaigns;
    }

    @GetMapping
    public List<Campaign> list() {
        return campaigns.active();
    }

    @PostMapping
    @PreAuthorize("isAuthenticated()")
    public Campaign create(@RequestBody Campaign campaign) {
        return campaigns.create(campaign);
    }

    @DeleteMapping("/{id}")
    @PreAuthorize("isAuthenticated()")
    public void delete(@PathVariable long id) {
        campaigns.delete(id);
    }
}
