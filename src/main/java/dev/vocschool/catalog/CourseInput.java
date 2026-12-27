package dev.vocschool.catalog;
import java.util.UUID;
public record CourseInput(String title,String description,UUID categoryId,Difficulty difficulty,int durationMinutes,long minorPrice) {
    public enum Difficulty { FOUNDATION, INTERMEDIATE, ADVANCED, UNSPECIFIED }
    public CourseInput {
        if(title==null || title.isBlank() || title.length()>160 || description==null || description.length()>12000 ||
          categoryId==null || difficulty==null || difficulty==Difficulty.UNSPECIFIED || durationMinutes<1 || durationMinutes>60000 || minorPrice<0 || minorPrice>100000000)
            throw new IllegalArgumentException("Invalid course data");
        title=title.strip(); description=description.strip();
    }
    static boolean hasDescription(String description){return !description.isBlank();}
}
